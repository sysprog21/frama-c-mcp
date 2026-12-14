use std::collections::{BTreeMap, BTreeSet};

use super::*;

// The gap machinery, which used to be 900 lines of this file.
use super::checkgaps::*;
use super::receipt::{isolated_receipt_has_no_goals, trim_receipt_goals, CHECK_ISOLATED_NO_GOALS};
// The verdict predicates, which used to be 583 more.
use super::verdicts::*;

pub const VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES: usize = 16 * 1024;

/// What check_proof_receipt needs from the check it is describing.
///
/// Grouped for the same reason ProofReceiptRequest is: three of these are
/// borrowed Values in a row and two more are borrowed strs, so a transposed
/// pair would compile and describe the wrong run.
struct CheckReceiptInputs<'a> {
    payload: &'a serde_json::Value,
    receipt_files: Vec<String>,
    eva: &'a serde_json::Value,
    wp: &'a serde_json::Value,
    goals: &'a [serde_json::Value],
    wanted_eva: bool,
    stable_scope: Option<&'a str>,
    properties: &'a std::collections::HashMap<String, serde_json::Value>,
}
const VERIFY_PROGRAM_STEP_READY_PREVIEW_ITEMS: usize = 16;

/// How many non-valid goals and undischarged alarms `check {detail: "summary"}`
/// keeps in full. Everything else collapses into counts. Five is enough to see
/// a pattern and small enough that the kept entries, which are the expensive
/// ones, cannot dominate the response.
const CHECK_SUMMARY_PREVIEW_ITEMS: usize = 5;

/// Hold the response to the advertised byte cap, shedding the cheapest thing
/// first: preview rows, then the blocked list inside next_action, then the
/// action itself, and only then the whole body.
///
/// next_action.args is never shed. It is a call for the caller to make, and a
/// shortened argument would quietly change what that call asks for.
pub fn finish_verify_program_step_response(mut response: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = response.as_object_mut() {
        obj.insert(
            "payload_budget".into(),
            json!({
                "cap_bytes": VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES,
                "bytes": 0,
                "omitted_fields": ["order", "verification_order", "scc_groups", "conclusions", "project_state"],
            }),
        );
    }
    let mut bytes = record_verify_program_step_payload_bytes(&mut response);

    // Keep one row of each preview first, which is enough to show the caller
    // what shape the omitted rows had. One retained row can itself be larger
    // than the budget, for example a generated function name or a cyclic SCC,
    // so the second pass keeps none.
    for keep in [1, 0] {
        if bytes <= VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES {
            break;
        }
        let mut shed = false;
        if let Some(obj) = response.as_object_mut() {
            shed |= omit_preview_rows(obj, "ready_functions", "ready_functions_omitted", keep);
            shed |= omit_preview_rows(obj, "frontier", "frontier_omitted", keep);
        }
        if shed {
            bytes = record_verify_program_step_payload_bytes(&mut response);
        }
    }

    // The blocked list rides inside next_action, so the passes above cannot
    // reach it. It arrives already previewed, so reaching here means even the
    // preview does not fit and no row of it can be kept.
    if bytes > VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES {
        let shed = response
            .get_mut("next_action")
            .and_then(|value| value.as_object_mut())
            .is_some_and(|action| {
                omit_preview_rows(action, "blocked_functions", "blocked_functions_omitted", 0)
            });
        if shed {
            bytes = record_verify_program_step_payload_bytes(&mut response);
        }
    }

    // The ready function's name also sits in next_action.args, which is not
    // shed. Drop the whole action instead, and only when that name is what put
    // the response over: the gate is the measurement, so the reason below is
    // true whenever it is printed.
    if bytes > VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES {
        let name_bytes = response
            .pointer("/next_action/args/function")
            .and_then(|value| value.as_str())
            .map(str::len)
            .unwrap_or(0);
        if name_bytes > 0 && bytes - name_bytes <= VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES {
            if let Some(obj) = response.as_object_mut() {
                obj.insert("next_action".into(), json!({
                    "tool": null,
                    "args": {},
                    "reason": "The ready function's name does not fit the response budget, so no call naming it can be sent; read the frontier with list.",
                    "blockers": ["oversized_function_name"],
                    "confidence": "high",
                }));
            }
            bytes = record_verify_program_step_payload_bytes(&mut response);
        }
    }

    // Two fields are still bounded only by the project: the in_progress names
    // echoed in args, which the passes above deliberately do not touch, and a
    // persist error carrying a path. Neither is reachable at this size in
    // practice, and this keeps the cap true rather than assuming so.
    if bytes > VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES {
        response = json!({
            "status": "payload_truncated",
            "next_action": {
                "tool": null,
                "args": {},
                "reason": "The response did not fit the payload budget with every omittable field already dropped; repeating the call returns this same answer.",
                "blockers": ["payload_budget"],
                "confidence": "high",
            },
            "payload_budget": {
                "cap_bytes": VERIFY_PROGRAM_STEP_RESPONSE_CAP_BYTES,
                "bytes": 0,
                "omitted_fields": ["response"],
            },
        });
        record_verify_program_step_payload_bytes(&mut response);
    }
    response
}

/// Shrink an array field to keep rows, and add the dropped ones to the count
/// named beside it. The count is cumulative: an earlier pass may already have
/// previewed the array, and those rows were never here to drop.
///
/// Answers whether any row went, so a caller measuring the result can skip the
/// measurement when nothing changed.
fn omit_preview_rows(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    field: &str,
    omitted: &str,
    keep: usize,
) -> bool {
    let already_omitted = obj
        .get(omitted)
        .and_then(|value| value.as_u64())
        .unwrap_or(0) as usize;
    let Some(items) = obj.get_mut(field).and_then(|value| value.as_array_mut()) else {
        return false;
    };
    let before = items.len();
    let total = before + already_omitted;
    items.truncate(keep);

    // Charge the rows that actually went, not an assumed one: truncate keeps
    // nothing when the array was already empty.
    let retained = items.len();
    obj.insert(omitted.into(), json!(total.saturating_sub(retained)));
    retained < before
}

/// The size of what is about to be sent. A payload that cannot be serialized
/// is reported as too large rather than as empty, so it trips the budget guard
/// instead of sailing past every check.
fn verify_program_step_payload_bytes(response: &serde_json::Value) -> usize {
    serde_json::to_string_pretty(response)
        .map(|text| text.len())
        .unwrap_or(usize::MAX)
}

/// Record the serialized size. Writing the number can change its digit count,
/// so measure again until the recorded value is the value being sent.
///
/// This terminates. Once payload_budget.bytes exists, the length is
/// constant + digits(recorded), which is non-decreasing in recorded, so the
/// iteration is monotone; it is bounded, since a usize has at most 20 digits;
/// and a bounded monotone integer sequence is eventually constant.
fn record_verify_program_step_payload_bytes(response: &mut serde_json::Value) -> usize {
    let mut recorded = 0;
    loop {
        let bytes = verify_program_step_payload_bytes(response);
        if bytes == recorded {
            return bytes;
        }
        recorded = bytes;
        if let Some(obj) = response
            .pointer_mut("/payload_budget")
            .and_then(|value| value.as_object_mut())
        {
            obj.insert("bytes".into(), json!(recorded));
        } else {
            return bytes;
        }
    }
}

async fn exec_eva_compute(client: &FramaCClient) -> Result<Vec<serde_json::Value>, FramaCError> {
    let mut diagnostics = Vec::new();
    match client
        .exec_with_diagnostics(
            "plugins.eva.analysis.compute",
            json!(null),
            EVA_COMPUTE_BUDGET,
        )
        .await
    {
        Ok(result) => {
            diagnostics.push(json!(result.diagnostics));
            Ok(diagnostics)
        }
        Err(FramaCError::CommandFailed {
            kind,
            diagnostics: diag,
            ..
        }) if kind == "REJECTED" => {
            diagnostics.push(json!(diag));
            let result = client
                .exec_with_diagnostics(
                    "plugins.eva.general.compute",
                    json!(null),
                    EVA_COMPUTE_BUDGET,
                )
                .await?;
            diagnostics.push(json!(result.diagnostics));
            Ok(diagnostics)
        }
        Err(err) => Err(err),
    }
}

/// The EVA parameters a receipt records, as receipt key against server request.
///
/// Deliberately not the same list as what eva-precision expands to. The
/// receipt describes what EVA ran with, so anything that moves the analysis
/// belongs here whether or not the meta-option is what moved it:
/// eva-default-loop-unroll is set by hand rather than by precision, and getMain
/// names the entry point the whole run is relative to. Read the other
/// direction, every option the 33.0 expansion touches is here, which is the
/// half that goes stale: an option added to the expansion and not to this table
/// is a run two matching receipts cannot tell apart.
///
/// Per-function overrides (eva-slevel-function and its siblings) are absent
/// because nothing here can set them. Frama-C is spawned with a fixed command
/// line and no user argument reaches it.
pub const EVA_READBACK_REQUESTS: &[(&str, &str)] = &[
    ("main_function", "kernel.parameters.getMain"),
    ("lib_entry", "kernel.parameters.getLibEntry"),
    ("precision", "kernel.parameters.getEvaPrecision"),
    ("slevel", "kernel.parameters.getEvaSlevel"),
    ("ilevel", "kernel.parameters.getEvaIlevel"),
    ("domains", "kernel.parameters.getEvaDomains"),
    ("plevel", "kernel.parameters.getEvaPlevel"),
    ("widening_delay", "kernel.parameters.getEvaWideningDelay"),
    (
        "subdivide_non_linear",
        "kernel.parameters.getEvaSubdivideNonLinear",
    ),
    (
        "partition_history",
        EVA_PARTITION_HISTORY,
    ),
    ("auto_loop_unroll", "kernel.parameters.getEvaAutoLoopUnroll"),
    ("min_loop_unroll", "kernel.parameters.getEvaMinLoopUnroll"),
    (
        "default_loop_unroll",
        "kernel.parameters.getEvaDefaultLoopUnroll",
    ),
    (
        "remove_redundant_alarms",
        "kernel.parameters.getEvaRemoveRedundantAlarms",
    ),
    ("split_return", "kernel.parameters.getEvaSplitReturn"),
    (
        "equality_through_calls",
        "kernel.parameters.getEvaEqualityThroughCalls",
    ),
    (
        "octagon_through_calls",
        "kernel.parameters.getEvaOctagonThroughCalls",
    ),
];

const EVA_PARTITION_HISTORY: &str = "kernel.parameters.getEvaPartitionHistory";
pub(super) const EVA_PARTITION_PATH: &str = "kernel.parameters.getEvaPartitionPath";

/// Selenium registers the renamed getter and keeps the old CLI spelling as a
/// deprecated alias. Both getters return the same integer where registered.
pub(super) fn eva_readback_replacement(request: &str) -> Option<&'static str> {
    (request == EVA_PARTITION_HISTORY).then_some(EVA_PARTITION_PATH)
}

/// The goal and alarm arrays as check reports them: summarized unless the
/// caller asked for "full". Taken by value, because the full arrays are the
/// answer on the full path and nothing reads them after this.
fn reported_arrays(
    summarize: bool,
    wp_goals: serde_json::Value,
    eva_alarms: serde_json::Value,
) -> (serde_json::Value, serde_json::Value) {
    if !summarize {
        return (wp_goals, eva_alarms);
    }
    (
        summarize_unless_skipped(&wp_goals, goal_needs_failure_classification, goal_summary_bucket),
        summarize_unless_skipped(&eva_alarms, alarm_is_undischarged, alarm_summary_bucket),
    )
}

/// Put the kernel's entry point and -lib-entry back to Frama-C's defaults
/// before WP reads them.
///
/// A scoped EVA run sets both, the kernel keeps them, and WP reads both: with
/// -main left at a function that has a caller, WP refused it as a
/// "(potentially) recursive" entry point, generated no goal for its
/// postcondition and turned its own requires into an obligation; measured,
/// check {function:"g", want:["eva"]} followed by check {want:["wp"]} came back
/// with 4 goals and WP_VERIFICATION_SKIPPED where a clean run has 6. Under a
/// leftover -lib-entry, main may not assume the globals' initializers, so the
/// proof of main changes too. Done here, inside run_wp after its lock, rather
/// than in check's WP step where it used to be: a standalone run_wp after a
/// scoped check never passed that step and proved under the stale pair.
/// Unconditional, because the stale value comes from the previous call, not
/// this one. Failing closed: a run that cannot reset them must not prove under
/// whatever they are.
///
/// Answers whether EVA's results survived. A change to either parameter
/// discards them: measured on 33.0, a scoped check {function:"square",
/// want:["eva"]} leaves EVA "computed" with two invalid statuses, and after
/// this reset it reads "not_computed" with neither. The comment this replaces,
/// in check's WP step, said the scoped alarms survive; they do inside that one
/// check only because it reads them before WP runs. An unreadable state is
/// treated as discarded, the reading that cannot overclaim.
async fn reset_wp_entry_state(client: &FramaCClient) -> Result<bool, McpError> {
    client
        .set("kernel.parameters.setMain", json!("main"))
        .await
        .map_err(McpError::from)?;
    client
        .set("kernel.parameters.setLibEntry", json!(false))
        .await
        .map_err(McpError::from)?;
    let state = get_eva_computation_state(client).await.ok();
    Ok(state.as_ref().and_then(|s| s.as_str()) == Some("computed"))
}

/// What program_facts reads off one check call, as one value.
pub struct ProgramFactInputs<'a> {
    pub pins: Option<&'a [PinnedProperty]>,
    pub mutants: bool,
    pub function: Option<&'a str>,
    /// The proof run's effective_wp_config, so the mutants are proved under
    /// the model and provers of the proof they are compared with.
    pub wp_config: &'a serde_json::Value,
    /// Audit allocation clauses after a successful WP step.
    pub audit_allocation: bool,
}

/// What program_facts hands back to check.
pub struct ProgramFacts {
    pub gaps: Vec<serde_json::Value>,
    pub mutant_probe: serde_json::Value,
    pub assumed_definitions: serde_json::Value,
}

/// Whether EVA starts from an unknown global state (-lib-entry).
///
/// Only the program's own entry point starts from the initializers, because
/// only there is "nothing ran before" true. Without it an entry other than
/// main is analyzed as if no other function ran first, so an alarm that
/// depends on a global another function set is never raised.
pub fn eva_lib_entry(main_function: &str) -> bool {
    main_function != "main"
}

async fn read_eva_option(client: &FramaCClient, request: &str) -> Result<serde_json::Value, String> {
    let result = client.get(request, json!(null)).await;
    let (Err(error), Some(replacement)) = (&result, eva_readback_replacement(request)) else {
        return result.map_err(|error| error.to_string());
    };
    if !error.is_missing_request() {
        return Err(error.to_string());
    }
    client.get(replacement, json!(null)).await.map_err(|fallback_error| {
        format!("{request}: {error}; {replacement}: {fallback_error}")
    })
}

/// What EVA actually ran with, read back rather than asserted.
///
/// The settings live on the Frama-C process and outlive one call. A profile
/// that leaves a parameter unset issues no setter, so whatever an earlier call
/// wrote is still in force, and reading it back is the only way a receipt can
/// describe the run rather than the request.
///
/// Issued after compute and never before. eva-precision is a meta-option that
/// expands at analysis time, measured on 32.1 and 33.0 alike, so a readback
/// taken before compute reports the values the expansion was about to
/// overwrite, which is the receipt lying in the other direction.
///
/// Best effort per key. A request this Frama-C does not answer costs its own
/// entry a reason and nothing else. Propagating instead would lose an analysis
/// that already ran to a failure in the code whose only job is to describe it,
/// and the caller would read that as EVA not having run.
async fn read_effective_eva_options(client: &FramaCClient) -> serde_json::Value {
    let mut effective = serde_json::Map::new();
    for (key, request) in EVA_READBACK_REQUESTS {
        let result = read_eva_option(client, request).await;
        let value = match result {
            Ok(value) => value,
            Err(error) => json!({"unavailable": error}),
        };
        effective.insert((*key).to_string(), value);
    }
    serde_json::Value::Object(effective)
}

async fn get_eva_computation_state(
    client: &FramaCClient,
) -> Result<serde_json::Value, FramaCError> {
    match client
        .get("plugins.eva.analysis.getComputationState", json!(null))
        .await
    {
        Ok(value) => Ok(value),
        Err(FramaCError::Rejected { .. }) => {
            client
                .get("plugins.eva.general.getComputationState", json!(null))
                .await
        }
        Err(err) => Err(err),
    }
}

async fn get_eva_program_stats(client: &FramaCClient) -> Result<serde_json::Value, FramaCError> {
    match client
        .get("plugins.eva.stats.getProgramStats", json!(null))
        .await
    {
        Ok(value) => Ok(value),
        Err(FramaCError::Rejected { .. }) => {
            client
                .get("plugins.eva.general.getProgramStats", json!(null))
                .await
        }
        Err(err) => Err(err),
    }
}

async fn get_eva_callers(
    client: &FramaCClient,
    declaration: &str,
) -> Result<serde_json::Value, FramaCError> {
    let mut callers = match client
        .get("plugins.eva.ast.getCallers", json!(declaration))
        .await
    {
        Err(error) if error.is_missing_request() => {
            client.get("plugins.eva.general.getCallers", json!(declaration)).await
        }
        other => other,
    }?;
    // Arsenic exposes stmt.sid as "rank". Selenium removes the field but
    // still carries the same sid in the statement-start marker.
    for row in callers.as_array_mut().into_iter().flatten() {
        let rank = row["stmt"].as_str()
            .and_then(|marker| bare_marker(marker).strip_prefix("#k"))
            .and_then(|sid| sid.parse::<u64>().ok());
        if let Some(rank) = rank.filter(|_| row.get("rank").is_none()) {
            row["rank"] = json!(rank);
        }
    }
    Ok(callers)
}

pub fn tool_result_json(result: CallToolResult) -> serde_json::Value {
    // structuredContent first, and moved rather than cloned: every caller owns
    // the result and drops it on the next line. Every tool that returns JSON
    // sets both halves from one value, so this is a shortcut and not a
    // different answer. It matters for a result this server did not build,
    // where reading only the text would report a structured-only result as
    // empty.
    if let Some(structured) = result.structured_content {
        return structured;
    }

    let text = result
        .content
        .iter()
        .filter_map(|content| match content {
            rmcp::model::ContentBlock::Text(text) => Some(text.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    serde_json::from_str(&text).unwrap_or_else(|_| json!(text))
}

fn check_step_error(error: &McpError) -> serde_json::Value {
    json!({
        "ok": false,
        "error": error.to_string(),
    })
}

pub(crate) fn check_step_failed(value: &serde_json::Value) -> bool {
    value.is_null()
        || value
        .get("ok")
        .and_then(|ok| ok.as_bool())
        .is_some_and(|ok| !ok)
}

/// One wording for "this server never handed out that receipt", because two
/// places answer it: the pre-check that runs before any Frama-C work, and the
/// lookup in wp_goal_diff after the lock was dropped and retaken.
pub(crate) fn unknown_since_error(since: &str) -> McpError {
    McpError::invalid_params(
        format!(
            "no run with proof_receipt.sha256 {since:?} in this session; \
             `since` names a receipt this server handed out, and they are not kept across restarts"
        ),
        None,
    )
}

/// What changed since a run the caller names by its receipt hash.
///
/// Keyed on stable_goal_id, which is what makes this a join rather than a
/// guess: measured across an injected requires, both runs carry the same ids
/// and exactly one status differs.
///
/// An id present now and absent then is "appeared", and the reverse is
/// "disappeared", because a goal that stopped existing is not a goal that got
/// proved. Merging the two into "newly_proved" would report an annotation
/// someone deleted as progress.
///
/// Transitions are classified on the discharged boundary rather than on the
/// status text, so a goal that stayed valid and started resting on hypotheses
/// nothing establishes is reported as lost rather than as unchanged. A move
/// between two undischarged statuses is neither progress nor regression:
/// unknown becoming timeout is a prover getting slower, not a proof being lost.
///
/// Compares occurrence by occurrence, so a receipt that repeats a stable id
/// keeps both rows instead of one silently shadowing the other.
pub fn proof_goal_diff(
    since: &str,
    previous: &[serde_json::Value],
    current: &[serde_json::Value],
) -> serde_json::Value {
    fn status_of(goal: &serde_json::Value) -> &str {
        goal.get("status")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
    }

    let progress = |goals: &[serde_json::Value]| {
        let proved = goals
            .iter()
            .filter(|goal| receipt_goal_is_progress(goal))
            .count();
        json!({
            "proved": proved,
            "total": goals.len(),
            "fraction": if goals.is_empty() { 0.0 } else { proved as f64 / goals.len() as f64 },
        })
    };

    // A stable id normally names one goal, but malformed or legacy receipts can
    // repeat one. Keep every occurrence and prefer a match with the same
    // progress state, then the same status, so reordering duplicates cannot
    // manufacture a transition.
    //
    // The candidate scan is linear in the size of one id's group, which is one
    // element for every id a well-formed receipt carries. Bucket by status if a
    // receipt ever repeats an id enough times for that to matter.
    let mut before: BTreeMap<&str, Vec<&serde_json::Value>> = BTreeMap::new();
    for goal in previous {
        if let Some(id) = goal.get("stable_goal_id").and_then(|value| value.as_str()) {
            before.entry(id).or_default().push(goal);
        }
    }

    let mut newly_proved = Vec::new();
    let mut newly_unproved = Vec::new();
    let mut status_changed = Vec::new();
    let mut appeared = Vec::new();
    let mut unchanged_count = 0usize;
    let mut shared_total = 0usize;
    let mut shared_proved_now = 0usize;
    let mut shared_proved_before = 0usize;

    for goal in current {
        let Some(id) = goal.get("stable_goal_id").and_then(|value| value.as_str()) else {
            continue;
        };
        let now = status_of(goal);
        let now_proved = receipt_goal_is_progress(goal);
        let earlier = before.get_mut(id).and_then(|candidates| {
            let position = candidates
                .iter()
                .enumerate()
                .min_by_key(|(_, candidate)| {
                    (
                        receipt_goal_is_progress(candidate) != now_proved,
                        status_of(candidate) != now,
                    )
                })
                .map(|(position, _)| position)?;
            Some(candidates.remove(position))
        });
        let was = earlier.map(status_of);

        // The status alone cannot explain every transition this reports. A goal
        // that stayed "valid" and started resting on hypotheses that cannot
        // hold moves from proved to not proved, so it lands in newly_unproved
        // carrying "valid" on both sides, which reads as a contradiction. These
        // two say which side of the boundary each run put it on.
        let row = json!({
            "stable_goal_id": id,
            "status": now,
            "was": was,
            "discharged": now_proved,
            "was_discharged": earlier.map(receipt_goal_is_progress),
        });
        let Some(earlier) = earlier else {
            appeared.push(row);
            continue;
        };

        let was_proved = receipt_goal_is_progress(earlier);
        shared_total += 1;
        shared_proved_now += usize::from(now_proved);
        shared_proved_before += usize::from(was_proved);

        if now_proved != was_proved {
            if now_proved {
                newly_proved.push(row);
            } else {
                newly_unproved.push(row);
            }
        } else if was == Some(now) {
            unchanged_count += 1;
        } else {
            status_changed.push(row);
        }
    }

    let disappeared: Vec<serde_json::Value> = before
        .into_iter()
        .flat_map(|(id, goals)| {
            goals
                .into_iter()
                .map(move |goal| {
                    json!({
                        "stable_goal_id": id,
                        "was": status_of(goal),
                        "was_discharged": receipt_goal_is_progress(goal),
                    })
                })
        })
        .collect();
    let comparable = shared_total == previous.len() && shared_total == current.len();
    let fraction_delta = if shared_total == 0 {
        0.0
    } else {
        (shared_proved_now as f64 - shared_proved_before as f64) / shared_total as f64
    };

    json!({
        "since": since,
        "progress": {
            "comparable": comparable,
            "fraction_delta": fraction_delta,
            "shared_total": shared_total,
            "before": progress(previous),
            "current": progress(current),
        },
        "newly_proved": newly_proved,
        "newly_unproved": newly_unproved,
        "status_changed": status_changed,
        "appeared": appeared,
        "disappeared": disappeared,
        "unchanged_count": unchanged_count,
    })
}

/// Whether a backend abort left a goal in this run without a verdict.
///
/// Attribution by message text was tried first and cannot work. WP emits the
/// abort in one place, as "Goal <label>: running prover <p> failed (...)",
/// where the label comes from a fixed table of goal kinds: Property,
/// Invariant, Preservation, Terminates, and a dozen more. It names a kind, not
/// a goal. Two of the fields a matcher would compare against, stable_goal_id
/// and hash_label, are minted by this server and cannot occur in Frama-C output
/// at all, and matching the generic label instead marks every goal of that kind
/// rather than the one that aborted. So the text gate was false on every real
/// run and true for the wrong goals on the one shape that overlapped.
///
/// WP does the attribution structurally instead. A prover run that failed
/// leaves the goal FAILED, which is the same status the per-goal classifier
/// reads, so a FAILED goal alongside an abort on the message stream is a goal
/// no prover answered. That is coarser than naming the goal, and it is the
/// resolution WP actually offers: an abort with every goal otherwise decided
/// costs nothing and is reported without touching the verdict.
pub fn wp_backend_anomaly_left_goal_unjudged(
    diagnosis: &serde_json::Value,
    goals: &serde_json::Value,
) -> bool {
    if !diagnosis.is_object() {
        return false;
    }
    goals
        .as_array()
        .into_iter()
        .flatten()
        .filter(|goal| goal_needs_failure_classification(goal))
        .any(|goal| {
            crate::mcp::status::own_status(goal).is_some_and(crate::mcp::status::status_is_failed)
        })
}


/// How Frama-C prints the goal name for each PKEnsures clause. All five are
/// assumed at a call site, so all five belong to the same finding;
/// description.ml
/// is where the spelling is fixed.
const POSTCONDITION_GOAL_NAMES: [&str; 5] = [
    "post-condition",
    "exit-condition",
    "return-condition",
    "breaking-condition",
    "continue-condition",
];

/// Findings for the goals a run leaves unproved that WP nonetheless hands to
/// later goals as hypotheses.
///
/// WP assumes an assertion it could not prove for everything sequenced after
/// it, and it assumes a function's postcondition at every call site. So a run
/// that reports "proved" for a conclusion, while an assertion feeding that
/// conclusion is still unproved, is not evidence the conclusion holds. The
/// tempting repair, adding intermediate assertions until the target goes
/// green, makes this worse: each unproved hint silently strengthens the
/// hypotheses of the goal it was meant to support.
///
/// This is reported per unproved goal rather than per (unproved, dependent)
/// pair. WP goal metadata carries no statement ordering, so the honest claim
/// is that later goals in the run may rest on this one, not that a specific
/// goal does.
///
/// Judged on the goal name as well as the classified kind. An assertion this
/// server injected carries a hash label, and "classify_wp_goal" answers "spec"
/// for anything whose name matches one, so a kind test alone misses every
/// assertion added through add_annotation or inject_all_annotations, which is
/// exactly the hint-until-green case above. RTE guards are left out: they are
/// assumed downstream too, but every open one already arrives as its own
/// finding, and the failing guard is the thing to fix rather than a hypothesis
/// anyone wrote on purpose.
pub fn unproved_assumption_findings(
    goals: &[serde_json::Value],
    function: Option<&str>,
) -> Vec<serde_json::Value> {
    let scope = function.unwrap_or("<run>");
    let mut findings = Vec::new();
    let mut seen = HashSet::new();
    for goal in goals {
        let status = normalize_frama_c_status(own_status(goal).unwrap_or("unknown"));

        // The same guard the GOAL_NOT_VALID loop applies, for the same reason.
        // A goal WP left unknown whose property consolidated to valid was
        // discharged by something else, and reporting it as an assumed
        // hypothesis contradicts the verdict the rest of the payload reports.
        // Reading counts_as_progress rather than the status alone is what picks
        // that up, since enrich_goal_with_property_status is where the
        // consolidated verdict lands.
        if check_goal_counts_as_progress(goal) {
            continue;
        }
        let kind = goal
            .get("goal_kind")
            .and_then(|value| value.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| classify_wp_goal(goal).0);
        let name = goal
            .get("frama_c_goal_name")
            .and_then(|value| value.as_str())
            .or_else(|| goal.get("name").and_then(|value| value.as_str()))
            .unwrap_or("<unnamed>");
        let name_lc = name.to_ascii_lowercase();
        let is_rte_guard = kind.starts_with("rte_");
        let is_assert = !is_rte_guard && (kind == "user_assert" || name_lc.contains("assertion"));

        // The whole PKEnsures family, not just the plain ensures. Frama-C
        // prints the abrupt-termination clauses as Exit-condition,
        // Return-condition, Breaking-condition and Continue-condition, none of
        // which contains "post-condition", and every one of them is assumed at
        // a call site exactly as an ensures is. Matching the plain name alone
        // reported the ordinary case and stayed quiet on the four that are
        // easier to get wrong.
        let is_postcondition = !is_rte_guard
            && !is_assert
            && POSTCONDITION_GOAL_NAMES
                .iter()
                .any(|marker| name_lc.contains(marker));
        if !(is_assert || is_postcondition) {
            continue;
        }
        let owner = crate::mcp::server::wpclass::goal_scope_key(goal);

        // Keyed on the goal's identity, not on its name. Frama-C names a goal
        // "Assertion" or "Post-condition" with no location in it, so a name is
        // shared by every unnamed assertion in the function and by one
        // postcondition per function in a whole-project run. Deduplicating on
        // the name alone reported the first and dropped the rest.
        let key = goal
            .get("stable_goal_id")
            .and_then(|value| value.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{owner}:{}:{name}", stable_goal_source_key(goal)));
        if !seen.insert(key.clone()) {
            continue;
        }
        let location = goal
            .get("source_location")
            .or_else(|| goal.get("source"))
            .or_else(|| goal.get("loc"));
        let file = location
            .and_then(|loc| loc.get("file").or_else(|| loc.get("base")))
            .and_then(|value| value.as_str())
            .unwrap_or("unknown");
        let line = location
            .and_then(|loc| loc.get("line"))
            .and_then(|value| value.as_u64());
        let column = location
            .and_then(|loc| loc.get("column").or_else(|| loc.get("col")))
            .and_then(|value| value.as_u64());
        let (what, who, fix) = if is_assert {
            (
                "assertion",
                "every goal sequenced after it in the same function",
                "Prove it, or delete it and record the gap. Do not add further \
                 assertions to make a dependent goal go green: an unproved hint \
                 is assumed too.",
            )
        } else {
            (
                "postcondition",
                "every call site of this function",
                "Prove it, or weaken the contract to what the body supports. \
                 An unproved postcondition is assumed by callers, so leaving it \
                 in place is strictly worse than not claiming it.",
            )
        };
        findings.push(json!({
            "id": format!("unproved-assumption:{scope}:{key}"),
            "severity": "high",
            "category": "unproved_assumption",
            "file": file,
            "line": line,
            "column": column,

            // The goal's own owner, not the run's target. This array arrives
            // unfiltered and is cumulative across startProofs calls in one
            // session, so a run scoped to one function still sees another
            // function's goals. Stamping the run's target on all of them named
            // the wrong function in the one field a reader uses to find the
            // code.
            "function": if owner.is_empty() { function.unwrap_or("") } else { owner },
            "stable_goal_id": goal.get("stable_goal_id").cloned().unwrap_or_else(|| json!(null)),

            // WP's own obligation id, carried so a consumer can join this back
            // to the scoped goal array. stable_goal_id cannot do that job: it
            // digests source_location and predicate, which arrive only with
            // enrichment against the property table, so the same goal digests
            // differently on the raw and enriched paths.
            "wpo": goal.get("wpo_id").or_else(|| goal.get("wpo")).cloned().unwrap_or_else(|| json!(null)),
            "clause_or_goal_kind": kind,
            "trigger": name,
            "current_behavior": format!("WP left this {what} at status {status}."),
            "why_problem": format!(
                "WP assumes an unproved {what} for {who}, so a conclusion this run \
                 reports as proved may rest on it rather than on the code."
            ),
            "suggested_fix": fix,
            "evidence": [{
                "field": "normalized_status",
                "value": status,
            }],
        }));
    }
    findings
}

/// The inputs the probe-and-receipt tail takes, as one value.
///
/// A struct rather than nine loose arguments, and four of them are the same
/// two types: two &str, two bool-ish name lists. Positional, those swap
/// silently and the run reports the right goals under the wrong provenance.
pub(crate) struct ProbeAndReceipt<'a> {
    pub client: &'a FramaCClient,
    pub response: &'a mut serde_json::Value,
    pub project_options: &'a ProjectLoadOptions,
    pub rte: bool,
    pub probe_functions: &'a [String],
    pub temp_dir_prefix: &'a str,
    pub source_files: Vec<String>,
    pub wp_goals: &'a [serde_json::Value],
    pub report_function: Option<&'a str>,
    pub smoke: bool,
}

/// What the probes over a printed AST are asked to describe.
///
/// A struct because the smoke probe added the eighth argument: the five
/// fields describe one run and travel together from attach_probe_and_receipt.
pub(crate) struct PrintedAstProbe<'a> {
    pub project_options: &'a ProjectLoadOptions,
    pub rte: bool,
    pub functions: &'a [String],
    pub temp_dir_prefix: &'a str,
    pub smoke: bool,
}

/// WP's goals, each carrying where its verdict came from.
///
/// One request per fetch rather than one per goal: measured on the 42 goals of
/// tutorial/verker-string.c, the plug-in answers all of them in 50 ms, where
/// the stock per-goal route (getProofStatus then getNodeInfos) takes 4.2 s.
///
/// A plug-in without the request, or one that fails, leaves every goal's
/// from_cache null, which reads as unknown. The fetch itself still succeeds:
/// not knowing whether a verdict was replayed is not a reason to have no goals.
pub async fn fetch_wp_goals(client: &FramaCClient) -> Result<Vec<serde_json::Value>, McpError> {
    let mut goals = reload_fetch(client, "plugins.wp.reloadGoals", "plugins.wp.fetchGoals").await?;
    let ids: Vec<&str> = goals
        .iter()
        .filter_map(|goal| goal.get("wpo").and_then(serde_json::Value::as_str))
        .collect();
    let stats = if ids.is_empty() {
        serde_json::Value::Null
    } else {
        client
            .get("plugins.ast-utils.getGoalCacheStats", json!({"goals": ids}))
            .await
            .unwrap_or(serde_json::Value::Null)
    };
    crate::mcp::server::wpclass::apply_cache_provenance(&mut goals, &stats);
    Ok(goals)
}

/// Keep only the goals of the selected properties.
///
/// WP's goal table still holds the goals earlier runs generated for the same
/// functions, so a narrowed run would otherwise report those beside its own.
pub fn retain_selected_goals(goals: &mut Vec<serde_json::Value>, selection: &[String]) {
    goals.retain(|goal| {
        goal.get("property")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|property| selection.iter().any(|key| key == property))
    });
}

/// What a run's goals are trimmed to before they are reported: the functions
/// the call named, the properties its filter selected, and any global goal
/// explicitly selected by that filter.
#[derive(Clone, Copy)]
pub struct GoalScope<'a> {
    pub functions: Option<&'a [String]>,
    pub properties: Option<&'a [String]>,
}

impl GoalScope<'_> {
    pub fn trim(&self, goals: &mut Vec<serde_json::Value>) {
        if let Some(selection) = self.properties {
            retain_selected_goals(goals, selection);
        }
        if let Some(functions) = self.functions {
            goals.retain(|goal| match goal["fct"].as_str() {
                Some(name) => functions.iter().any(|function| function == name),
                None => self.properties.is_some(),
            });
        }
    }
}

/// The keys of the property rows a WP prop filter selects; see
/// select_prop_markers for the syntax.
pub fn select_prop_rows(rows: &[&serde_json::Value], prop: &str) -> Vec<String> {
    let entries: Vec<(bool, &str)> = prop
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| match entry.strip_prefix('-') {
            Some(rest) => (false, rest.trim()),
            None => (true, entry.strip_prefix('+').unwrap_or(entry).trim()),
        })
        .collect();
    let matches = |row: &serde_json::Value, pattern: &str| match pattern.strip_prefix('@') {
        Some(category) => row["kind"]
            .as_str()
            .is_some_and(|kind| kind == category || kind.ends_with(&format!("_{category}"))),
        None => row["names"]
            .as_array()
            .is_some_and(|names| names.iter().any(|name| name.as_str() == Some(pattern))),
    };
    let any_positive = entries.iter().any(|(positive, _)| *positive);
    rows.iter()
        .filter(|row| {
            let included = !any_positive
                || entries.iter().any(|(positive, pattern)| *positive && matches(row, pattern));
            let excluded = entries.iter().any(|(positive, pattern)| !*positive && matches(row, pattern));
            included && !excluded
        })
        .filter_map(|row| row["key"].as_str().map(str::to_string))
        .collect()
}

/// Whether this run was asked for smoke tests at all, by either spelling.
///
/// check asks through smoke_probe, a caller through smoke. Both mean the same
/// thing on either route, so neither route reads params.smoke alone. check
/// forwards the caller's provers, which sends the run down the isolated CLI
/// route, where a gate reading params.smoke saw None and ran no smoke probe.
/// The call then reported SMOKE_TEST_UNCHECKED with "WP did not complete",
/// which was false; WP completed and the route ignored the request.
///
/// Which route runs the probe is decided by provers alone, before this is
/// asked: the socket route is reached only without them.
pub(crate) fn smoke_requested(params: &RunWpParams) -> bool {
    params.smoke == Some(true) || params.smoke_probe
}

/// What a WP run is about to prove, read off the session state in one go.
///
/// A struct rather than a tuple because the last field is the odd one out: four
/// of these describe the project, and changed_from describes this process's
/// history with it. A five-tuple at the call site said none of that.
struct WpRunSubject {
    requested_model: String,
    rte_enabled: bool,
    source_files: Vec<String>,
    project_options: ProjectLoadOptions,

    /// The model this process last proved under, when it differs from the one
    /// being asked for now, so an abort can be explained by the change.
    changed_from: Option<String>,
}

/// Put a printed AST on disk for a process that can only read files.
///
/// A random O_EXCL directory, for the reason materialize_check_source gives at
/// length. The e-ACSL site was the worse of the two before this was shared: it
/// created the directory and never removed it, so there was no race to win, an
/// attacker planted a symlink at current-ast.c once, and every later call wrote
/// through it into something run_e_acsl then compiles and runs.
///
/// The guard goes back to the caller. Dropping it removes the directory, so a
/// caller that needs the file to outlive one statement has to hold it.
pub(crate) fn write_ast_source_file(
    source: &str,
    prefix: &str,
) -> Result<(String, tempfile::TempDir), McpError> {
    let dir = private_temp_dir(prefix).map_err(|error| {
        McpError::internal_error(format!("failed to create a temp dir: {error}"), None)
    })?;
    let path = dir.path().join("current-ast.c");
    std::fs::write(&path, source).map_err(|error| {
        McpError::internal_error(format!("failed to write {}: {error}", path.display()), None)
    })?;
    Ok((path.display().to_string(), dir))
}

/// The options a probe over a printed AST is given, from the ones the project
/// was loaded with.
///
/// Only the machine description survives, and dropping the other two is the
/// point rather than an omission. A printed AST is one already-preprocessed
/// translation unit: it has no include directive left for -cpp-extra-args to
/// affect, and -compilation-db maps the project's own source paths to flags,
/// so pointing it at a temporary file in a temporary directory asks it about a
/// path it does not describe. The machine description is not optional in the
/// same way, because it fixes sizeof and alignof and those decide which
/// separations the memory model needs, which is the whole question here.
///
/// Destructured exhaustively rather than written as a struct update, for the
/// reason project_cli_args gives: a field added to ProjectLoadOptions has to
/// become a compile error here, or a printed-source probe quietly goes on
/// running under the old set while the loaded project uses the new one. Every
/// field dropped is named below with why, so adding one is a decision rather
/// than an omission.
pub fn printed_source_options(options: &ProjectLoadOptions) -> ProjectLoadOptions {
    let ProjectLoadOptions {
        machdep,

        // The database maps the project's own source paths to flags, so it has
        // nothing to say about a temporary file in a temporary directory.
        compilation_database: _,

        // Preprocessor settings, and a printed AST has already been through the
        // preprocessor: there is no include directive left for these to affect.
        include_paths: _,
        defines: _,
        force_includes: _,
        isystem_paths: _,
        nostdinc: _,

        // Not emitted by project_cli_args for anyone. The probe decides
        // whether to ask WP for RTE from what the run it
        // describes actually guarded, but unsigned_rte_args needs this
        // load-time setting to decide whether those guards included unsigned
        // overflow and downcast checks.
        rte,

        // Carried, because the probe passes the unsigned options beside -wp-rte
        // and has to pass the same ones the run did. The pointer option rides
        // with them.
        unsigned_rte_skipped,
        pointer_rte_requested,

        // Printed into the AST the probe re-reads, like the other
        // force-includes, so nothing to carry.
        builtin_models: _,

        // Dropped: the printed AST no longer contains the inlined function, so
        // passing the option again makes Frama-C abort on a missing name.
        inline_calls: _,
    } = options;

    ProjectLoadOptions {
        // The one that survives. It fixes sizeof and alignof, and those decide
        // which separations the memory model needs, which is the whole question
        // a probe is asking.
        machdep: machdep.clone(),
        rte: *rte,
        unsigned_rte_skipped: *unsigned_rte_skipped,
        pointer_rte_requested: *pointer_rte_requested,
        ..ProjectLoadOptions::default()
    }
}

pub fn assumed_callee_contract_findings(
    caller: &str,
    context: &serde_json::Value,
) -> Vec<serde_json::Value> {
    let Some(callees) = context.get("callees").and_then(|value| value.as_array()) else {
        return Vec::new();
    };
    callees
        .iter()
        .filter_map(|callee| {
            let contract = callee.get("contract")?;
            let contract_assigns_any = contract
                .get("assigns")
                .and_then(|assigns| assigns.get("kind"))
                .and_then(|value| value.as_str())
                == Some("any");
            let behavior_assigns_any = contract
                .get("behaviors")
                .and_then(|value| value.as_array())
                .is_some_and(|behaviors| {
                    behaviors.iter().any(|behavior| {
                        behavior
                            .get("assigns")
                            .and_then(|assigns| assigns.get("kind"))
                            .and_then(|value| value.as_str())
                            == Some("any")
                    })
                });
            if !(contract_assigns_any || behavior_assigns_any) {
                return None;
            }
            let callee_name = callee
                .get("function")
                .and_then(|value| value.as_str())
                .unwrap_or("<unknown>");
            Some(json!({
                "id": format!("assumed-callee-contract:{caller}:{callee_name}"),
                "severity": "high",
                "category": "assumed_callee_contract",
                "function": caller,
                "callee": callee_name,
                "source_location": callee.get("loc").cloned().unwrap_or_else(|| json!(null)),
                "message": format!("callee {callee_name} has no finite assigns clause; WP may treat the call frame unsafely."),
                "suggested_fix": format!("Add an explicit assigns clause to {callee_name} before trusting caller proof results."),
                "evidence": [{
                    "field": "contract.assigns.kind",
                    "value": "any"
                }],
            }))
        })
        .collect()
}

/// The pointer a precondition has to constrain, from the callee expression the
/// plug-in printed.
///
/// The plug-in prints the call's lhost, and CIL normalizes "f()" through a
/// pointer formal to "( *f)()", so what arrives is "*f" rather than "f". A
/// precondition constrains the pointer and not its target, so pasting the
/// printed form would produce "requires *f == &seta;", which is a type error.
/// The dereference comes off here, and the parentheses a nested expression
/// prints with come off behind it, so "*(state->handler)" names
/// "state->handler".
fn pointer_expression(callee: &str) -> &str {
    let inner = callee.trim();
    let inner = inner.strip_prefix('*').unwrap_or(inner).trim();
    match inner.strip_prefix('(').and_then(|rest| rest.strip_suffix(')')) {
        Some(unwrapped) if !unwrapped.contains('(') && !unwrapped.contains(')') => {
            unwrapped.trim()
        }
        _ => inner,
    }
}

/// The calls this server could not name a callee for.
///
/// "direct_callee_visitor" in the plug-in records a call whose host is not a
/// Var instead of skipping it, and "getContractContext" returns the list as
/// "unresolved_callees" beside a "callee_resolution_complete" boolean. Nothing
/// read either until this: the plug-in computed the answer, two tests agreed
/// the fields were present, and no consumer ever looked at one being false.
///
/// It matters because of what WP does with such a call. Measured on Frama-C
/// 32.1, over a function whose body is one call through a pointer formal: with
/// no calls clause WP warns "no 'calls' specification for statement(s) ...
/// Assuming that they can call 'run'", which makes the function recursive,
/// pulls in a decreases obligation, and leaves 4 of 9 goals at Timeout. This
/// server reports those as GOAL_NOT_VALID with PROVER_TIMEOUT beside them, so
/// the cause a caller reads is the prover and the next action it invites, more
/// time, cannot work. Adding "calls seta;" takes the same file to 9 of 10 and
/// a precondition pinning the pointer takes it to 10 of 10.
///
/// This reports the call shape, not the annotation: the visitor walks the AST
/// and a statement's own code annotations are not part of what it walks, so
/// the finding stays after a calls clause is added. That over-reports in the
/// direction the fail-loud rule asks for, and the message says so rather than
/// leaving a reader to discover it.
pub fn unresolved_call_findings(
    caller: &str,
    context: &serde_json::Value,
) -> Vec<serde_json::Value> {
    let Some(unresolved) = context
        .get("unresolved_callees")
        .and_then(|value| value.as_array())
    else {
        return Vec::new();
    };
    unresolved
        .iter()
        .map(|call| {
            let sid = call.get("sid").cloned().unwrap_or_else(|| json!(null));
            let expression = call
                .get("callee")
                .and_then(|value| value.as_str())
                .unwrap_or("<unknown>");
            let pointer = pointer_expression(expression);

            // The statement id is in the id because a function can hold several
            // indirect calls and each one needs its own clause. Findings are
            // deduplicated by id downstream, so an id naming only the caller
            // would report the first call and drop the rest.
            json!({
                "id": format!("unresolved-call:{caller}:{sid}"),
                "severity": "high",
                "category": "unresolved_call",
                "function": caller,
                "callee_expression": expression,
                "stmt_id": sid,
                "source_location": call.get("loc").cloned().unwrap_or_else(|| json!(null)),
                "message": format!(
                    "{caller} calls through {expression}, which names no callee. Without a calls \
                     clause WP assumes the pointer may reach any function, including {caller} \
                     itself, and the goals that follow are unprovable rather than slow."
                ),

                // Conditional, because this reads the call shape and not the
                // annotation: the same finding is still produced once a calls
                // clause and a precondition are in place and every goal is
                // valid, and an unconditional sentence would then contradict
                // the goals reported beside it.
                "why_problem":
                    "Unless a calls clause at this statement names the callee set, WP has no \
                     contract to use here and assumes the worst one. The goals it then leaves \
                     open are reported as prover timeouts, which names the prover for a defect \
                     that is a missing annotation.",
                "suggested_fix": format!(
                    "Write the callee set at the call site, as in /*@ calls impl_a, impl_b; */ \
                     before the statement, naming every function the pointer may hold. Then \
                     constrain the pointer in {caller}'s own contract, as in \
                     requires {pointer} == &impl_a;, naming the one it actually holds. The calls \
                     clause alone leaves the call-point goal open, because nothing yet says \
                     which function the pointer holds."
                ),
                "evidence": [{
                    "field": "unresolved_callees[].callee",
                    "value": expression,
                }],
            })
        })
        .collect()
}

async fn main_contract_shape_findings(
    client: &FramaCClient,
    function_names: &[String],
) -> Vec<serde_json::Value> {
    let mut findings = Vec::new();
    for function in function_names {
        let Ok(context) = client
            .get("plugins.ast-utils.getContractContext", json!(function))
            .await
        else {
            continue;
        };
        findings.extend(assumed_callee_contract_findings(function, &context));
        findings.extend(unconstrained_assigns_findings(function, &context));
        findings.extend(result_unconstrained_findings(function, &context));

        // Appended last on purpose. This walk order is hashed into the proof
        // receipt, so a new producer inserted among the others would change
        // every receipt over a function that has one of the older findings.
        findings.extend(unresolved_call_findings(function, &context));
    }
    findings
}

/// The lemma to attack first, ahead of anything it poisons.
///
/// WP assumes every lemma while discharging the goals around it, so one that
/// no prover discharged is not a gap beside the others: it is the reason some
/// of them look valid. Ranking it under the alarms it licensed sends a reader
/// at a symptom, which is what a run over count-logic.c did, recommending an
/// investigation of a mem_access alarm while three assumed lemmas left ten
/// goals valid only under hypothesis.
pub(crate) fn first_unproved_lemma_next_call(
    alarms: &serde_json::Value,
    wp_goals: &serde_json::Value,
) -> Option<serde_json::Value> {
    alarms.as_array()?.iter().find_map(|property| {
        if !property_is_unproved_lemma(property, wp_goals) {
            return None;
        }
        let marker = value_marker(property)?;
        Some(json!({
            "tool": "get_wp_goals",
            "args": {"want": ["investigation"], "marker": marker, "depth": "deep"},
            "reason": "A lemma is assumed by every goal around it and no prover discharged it, \
                       so the proofs that rest on it are worth no more than the lemma is. \
                       A lemma over a recursive logic function usually needs induction rather \
                       than a longer timeout.",
        }))
    })
}

pub(crate) fn first_alarm_next_call(alarms: &serde_json::Value) -> Option<serde_json::Value> {
    alarms.as_array()?.iter().find_map(|alarm| {
        if !alarm_is_undischarged(alarm) {
            return None;
        }
        let marker = value_marker(alarm)?;
        Some(json!({
            "tool": "get_wp_goals",
            "args": {"want": ["investigation"], "marker": marker, "depth": "normal"},
            "reason": "EVA reported a runtime-error alarm that needs investigation.",
        }))
    })
}

/// One goal's classification, with the advice its key names folded back in.
///
/// get_wp_goals sends each advice once, on the first classified goal of its
/// key, because repeating it per goal is what made a stuck function
/// unreadable. That is right for an array a caller reads whole and wrong the
/// moment a single classification is lifted out of it: quoted on its own, a
/// non-carrier's classification is status plumbing and an advice_key pointing
/// at a sibling the caller was never handed. Anything embedding one goal has
/// to resolve the key first, which is what this does.
pub fn classification_with_advice(
    goal: &serde_json::Value,
    goals: &[serde_json::Value],
) -> serde_json::Value {
    let mut classification = goal
        .get("failure_classification")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    if classification.get("advice").is_some() {
        return classification;
    }
    let Some(key) = classification
        .get("advice_key")
        .and_then(|value| value.as_str())
        .map(str::to_string)
    else {
        return classification;
    };
    let advice = goals.iter().find_map(|sibling| {
        let sibling = sibling.get("failure_classification")?;
        if sibling.get("advice_key").and_then(|value| value.as_str()) != Some(key.as_str()) {
            return None;
        }
        sibling.get("advice").cloned()
    });
    if let (Some(advice), Some(object)) = (advice, classification.as_object_mut()) {
        object.insert("advice".to_string(), advice);
    }
    classification
}

pub(crate) fn first_wp_goal_next_call(
    goals: &serde_json::Value,
    function: Option<&str>,
) -> Option<serde_json::Value> {
    let goals = goals.as_array()?;
    goals.iter().find_map(|goal| {
        let normalized_status = goal
            .get("normalized_status")
            .and_then(|value| value.as_str())
            .or_else(|| {
                goal.get("normalized_property_status")
                    .and_then(|value| value.as_str())
            });
        let raw_status = goal
            .get("raw_status")
            .and_then(|value| value.as_str())
            .map(str::to_ascii_lowercase);
        if normalized_status == Some("valid") || raw_status.as_deref() == Some("valid") {
            return None;
        }
        let classification = classification_with_advice(goal, goals);
        if let Some(function) = function {
            Some(json!({
                "tool": "get_wp_goals",
                "args": {"want": ["vc"], "function": function},
                "reason": "WP has a non-valid goal; inspect VC details and the attached failure_classification before changing the annotation.",
                "classification": classification,
            }))
        } else {
            Some(json!({
                "tool": "get_wp_goals",
                "args": {},
                "reason": "WP has a non-valid goal; inspect its failure_classification before changing the annotation.",
                "classification": classification,
            }))
        }
    })
}

/// Which instance a run_wp call is for, once its arguments are known to be
/// consistent.
///
/// One call proves in one process. A list naming both a sandbox and a main
/// function is refused rather than split, because the two are different
/// projects and a single verdict over them would describe neither.
enum RunWpScope {
    Main,
    Sandbox,
}

fn run_wp_target_scope(params: &RunWpParams) -> Result<RunWpScope, McpError> {
    let Some(names) = params.functions.as_ref() else {
        return Ok(RunWpScope::Main);
    };
    let has_sandbox = names.iter().any(|name| name.contains(':'));
    let has_main = names.iter().any(|name| !name.contains(':'));
    if has_sandbox && has_main {
        return Err(McpError::invalid_params(
            "functions must all target main or the same sandbox",
            None,
        ));
    }
    if has_sandbox {
        return Ok(RunWpScope::Sandbox);
    }
    Ok(RunWpScope::Main)
}

/// Write inline C source to a temporary file for one check.
///
/// Returns the guard as well as the paths, and the caller holds it for the rest
/// of the run. That is what bounds the directory's life: it exists while
/// Frama-C is reading it and is gone when the call that made it returns, so
/// there is no leftover for a later check to analyze and nothing to clean up by
/// hand.
///
/// An earlier version kept the newest directory in a process-global slot and
/// deleted the previous one. That was the wrong owner twice over. The slot is
/// per process while the reader is per server, and lib.rs and the test harness
/// both build two servers in one process, so one server's check could delete
/// the directory the other was still reading; and two concurrent checks on one
/// server raced the same way, because the Frama-C client mutex is taken after
/// this runs. Nothing has to arbitrate if the guard simply lives on the stack
/// of the call that owns it.
///
/// The name is random rather than the process id. It used to be
/// "frama-c-check-<pid>", which is fixed for the life of the server and
/// guessable by anyone who can enumerate pids, in a world-writable directory.
/// remove_dir_all refuses to descend a symlink so the delete was safe, but
/// create_dir_all succeeds against a directory that already exists and
/// fs::write follows a symlink at input.c, so a local attacker who won the
/// window between the two got an arbitrary file overwrite as this user, and
/// could retry it on every call because the path never moved. private_temp_dir
/// creates with O_EXCL at a random name and mode 0700, which closes the class
/// instead of narrowing the window.
/// The prefix of the scratch directory a check writes inline source into.
///
/// Shared with receipt_source_path, which has to recognise the directory to
/// keep it out of the receipt.
pub const CHECK_SCRATCH_PREFIX: &str = "frama-c-check-";

fn materialize_check_source(
    source: &str,
) -> Result<(Vec<String>, String, tempfile::TempDir), McpError> {
    let dir = private_temp_dir("frama-c-check-").map_err(|error| {
        McpError::internal_error(
            format!("failed to create temporary C source directory: {error}"),
            None,
        )
    })?;

    let path = dir.path().join("input.c");
    std::fs::write(&path, source).map_err(|error| {
        McpError::internal_error(format!("failed to write temporary C source: {error}"), None)
    })?;
    Ok((
        vec![path.display().to_string()],
        dir.path().display().to_string(),
        dir,
    ))
}

/// The proofread report for a main-instance run: what the goals say, plus what
/// the contracts in scope leave unsaid.
///
/// The contract-shape findings are merged into the same report rather than
/// reported beside it, because a caller reads one list and a finding in a
/// second one is a finding nobody sees.
async fn main_proofread_report(
    client: &FramaCClient,
    wp_goals: &[serde_json::Value],
    function_names: &[String],
    report_function: Option<&str>,
) -> serde_json::Value {
    let assumed_findings = main_contract_shape_findings(client, function_names).await;
    if assumed_findings.is_empty() {
        return proofread_report_from_wp_goals(wp_goals, report_function);
    }
    let mut findings = proofread_report_from_wp_goals(wp_goals, report_function)
        .get("findings")
        .and_then(|findings| findings.as_array())
        .cloned()
        .unwrap_or_default();
    findings.extend(assumed_findings);
    proofread_report(findings)
}

/// Say that a drain ended because the queue was cancelled, not because the
/// proofs finished.
///
/// The two are indistinguishable from the drain's own point of view, and a
/// partial goal list reported under a clean drain reads as a complete proof.
/// The payload is wrapped rather than indexed when it is not an object, which
/// is what drain_wp_tasks returns whenever it cannot count the queue.
fn mark_cancelled_mid_run(tasks: &mut serde_json::Value) {
    match tasks.as_object_mut() {
        Some(object) => {
            object.insert("drained".to_string(), json!(false));
            object.insert("cancelled_mid_run".to_string(), json!(true));
        }
        None => {
            *tasks = json!({
                "tasks": tasks,
                "drained": false,
                "cancelled_mid_run": true,
            });
        }
    }
}

pub(super) struct WpProofProgress {
    pub tasks: serde_json::Value,
    pub diagnostics: Vec<serde_json::Value>,
    budget: Duration,
    cancel_epoch: Option<u64>,
}

impl WpProofProgress {
    pub async fn drain(
        client: &FramaCClient,
        params: &RunWpParams,
        diagnostics: Vec<serde_json::Value>,
        cancel_epoch: Option<u64>,
    ) -> Result<Self, McpError> {
        let budget = params
            .drain_timeout_seconds
            .map(|seconds| Duration::from_secs(seconds.min(WP_DRAIN_BUDGET.as_secs())))
            .unwrap_or(WP_DRAIN_BUDGET);
        let tasks = drain_wp_tasks(client, budget).await?;
        Ok(Self { tasks, diagnostics, budget, cancel_epoch })
    }

    fn drained(&self) -> bool {
        self.tasks["drained"] == true
    }

    fn check_cancelled(&mut self, server: &FramaCMcpServer) {
        if self.cancel_epoch.is_some_and(|epoch| {
            epoch != server.wp_cancel_epoch.load(std::sync::atomic::Ordering::SeqCst)
        }) {
            mark_cancelled_mid_run(&mut self.tasks);
        }
    }

    async fn prove_and_fetch(
        &mut self,
        client: &FramaCClient,
        markers: Option<&[String]>,
    ) -> Result<Vec<serde_json::Value>, McpError> {
        self.diagnostics.extend(start_wp_proofs(client, markers).await?);
        // A later drain describes the later queue only. What the earlier
        // selection could not schedule stays true of the run, so it is
        // carried over rather than lost with the replaced status.
        let carried: Vec<_> = ["property_selection_incomplete", "unresolved_properties"]
            .into_iter()
            .filter_map(|key| self.tasks.get(key).map(|value| (key, value.clone())))
            .collect();
        self.tasks = drain_wp_tasks(client, self.budget).await?;
        for (key, value) in carried {
            self.tasks[key] = value;
        }
        fetch_wp_goals(client).await
    }
}

struct WpTimeoutRetry<'a> {
    params: &'a RunWpParams,
    provers: Option<&'a Vec<String>>,
    markers: Option<&'a [String]>,
    scope: GoalScope<'a>,
}

/// Fold each verification condition together with the goal it belongs to.
///
/// A VC and a goal are two views of one obligation: the VC carries the
/// sequent, the goal carries the verdict and the identity every other tool
/// reports it under. A VC with no matching goal still gets a prover result and
/// a classification, so a caller reading one list is not left guessing which
/// half is missing.
pub fn enrich_vcs_with_goals(
    vcs: &mut [serde_json::Value],
    function_marker: Option<&str>,
    function: &str,
    goals_by_wpo: &HashMap<String, serde_json::Value>,
) {
    for vc in &mut *vcs {
        add_identity_fields(vc);
        if let (Some(obj), Some(marker)) = (vc.as_object_mut(), function_marker.as_ref()) {
            obj.entry("function_marker".to_string())
                .or_insert_with(|| serde_json::Value::String(marker.to_string()));
        }
        if let Some(obj) = vc.as_object_mut() {
            let raw_vc_text = json!({
                "hypotheses": obj.get("hypotheses").cloned().unwrap_or_else(|| json!([])),
                "goal": obj.get("goal").cloned().unwrap_or_else(|| json!(null)),
            });
            obj.entry("function".to_string())
                .or_insert_with(|| serde_json::Value::String(function.to_string()));
            if let Some(clause) = obj.get("clause").cloned() {
                obj.entry("related_acsl_clause".to_string())
                    .or_insert(clause);
            }
            obj.entry("sequent".to_string())
                .or_insert_with(|| json!(render_sequent(&raw_vc_text)));
            obj.entry("raw_vc_text".to_string()).or_insert(raw_vc_text);
        }
        let matching_goal = vc
            .get("wpo_id")
            .and_then(|v| v.as_str())
            .and_then(|wpo| goals_by_wpo.get(wpo));
        if let (Some(obj), Some(goal)) = (vc.as_object_mut(), matching_goal) {
            for field in [
                "status",
                "raw_status",
                "normalized_status",
                "raw_property_status",
                "normalized_property_status",
                "counts_as_progress",
                "vacuous",
                "requires_hypotheses",
                "property_marker",
                "property",
                "kinstr_marker",
                "source_location",
                "goal_kind",
                "stable_goal_id",
                "frama_c_goal_name",
                "hash_label",
                "failure_classification",

                // Listed, or detail mode would drop what list mode reports
                // about a replayed verdict.
                "from_cache",
            ] {
                if let Some(value) = goal.get(field).cloned() {
                    obj.entry(field.to_string()).or_insert(value);
                }
            }
            obj.entry("prover_result".to_string())
                .or_insert_with(|| wp_prover_result(goal));
            let goal_hash = goal
                .get("hash_label")
                .or_else(|| goal.get("wpo_id"))
                .or_else(|| goal.get("wpo"))
                .cloned();
            if let Some(goal_hash) = goal_hash {
                obj.entry("goal_hash".to_string()).or_insert(goal_hash);
            }
        } else {
            let prover_result = wp_prover_result(vc);

            // The same shape the goals above carry. A VC that matched no goal
            // used to get the unsplit classification, so one reply could hand a
            // caller two different layouts under one field name: siblings with
            // an advice_key naming a shared block, and this one with the same
            // content spread across proofread_report, runtime_check_suggestion
            // and semantic_verdict and no key at all.
            let failure_classification = goal_needs_failure_classification(vc)
                .then(|| goal_classification_with_own_advice(vc, Some(function)));
            if let Some(obj) = vc.as_object_mut() {
                obj.entry("prover_result".to_string())
                    .or_insert(prover_result);
                if let Some(classification) = failure_classification {
                    obj.entry("failure_classification".to_string())
                        .or_insert(classification);
                }
            }
        }

        // Only where a failure_classification is owed, so a proved VC pays
        // nothing for it.
        if goal_needs_failure_classification(vc) {
            let triage = vc_triage(vc);
            if let Some(obj) = vc.as_object_mut() {
                obj.entry("triage".to_string()).or_insert(triage);
            }
        }
    }
}

/// A profile as it stood when the run was configured.
///
/// The echo goes in the response; the floor is checked after the run. Both are
/// taken from one snapshot because the registry is replaceable: reload_project
/// swaps it before waiting on main_wp_lock, so re-reading the profile after the
/// proof would judge this run by a target it was never configured for.
pub struct AppliedProfile {
    /// The name this run was configured under.
    ///
    /// Carried rather than read back from params at the check. The pair was
    /// destructured from two Options that cannot disagree, which invited a
    /// reader to work out a half-state that does not exist:
    /// apply_verify_profile returns None exactly when verify_profile is None,
    /// and never clears it.
    pub name: String,
    pub echo: serde_json::Value,
    pub min_goals: Option<u32>,
}

/// The refusal for a run that generated fewer obligations than its target
/// requires, or None when it cleared the floor.
///
/// "N of N discharged" is not evidence on its own: an emptied function body or
/// a dropped contract discharges 0 of 0 and reports success, and every other
/// check on this path would pass it. A build system carrying such a floor is
/// carrying the only check that catches that, so a profile that states one is
/// stating something the server cannot otherwise know.
///
/// Refused rather than reported: a caller who asked for this target's evidence
/// and got a thinner program has no use for the verdict. Split out of run_wp so
/// the rule is testable without a live Frama-C, and because run_wp was at the
/// repo's function-length ceiling.
///
/// No floor means the target declares none, which is not a floor of zero.
///
/// Counted over the target's own obligations rather than over the whole goal
/// table, which is what fetchGoals returns: it carries goals from functions
/// proved earlier in the session and goals left at NORESULT by -wp-prop. So
/// run_wp on one function followed by a profiled run on another would have let
/// the first function's goals clear the second's floor, which is the emptied
/// body this check exists to catch. check reloads first and never saw it; a
/// direct run_wp in a CEGIS loop is where the stale goals live.
pub fn goal_floor_shortfall(
    name: &str,
    min_goals: Option<u32>,
    goals: &[serde_json::Value],
    functions: &[String],
) -> Option<String> {
    let min_goals = min_goals?;
    let generated = goals_owned_by(goals, functions);
    if generated >= min_goals as usize {
        return None;
    }
    Some(format!(
        "verify_profile \"{name}\" requires at least {min_goals} obligations and this run \
         generated {generated} for {functions:?}, so it is not that target's evidence however \
         many discharged. A dropped contract or an emptied body proves 0 of 0. WP did run: the \
         goals are in Frama-C's table and reading them back through get_wp_goals or check \
         reports the verdict this refusal is about, and any RTE guards this call generated are \
         still in the AST."
    ))
}

/// How many of these goals belong to the functions a run was asked about.
///
/// A goal names its function in "fct", which is a name rather than one of the
/// reallocated "#F" markers, and a goal that names no function is not counted.
///
/// Counting the unnamed was the first answer here, on the argument that a false
/// refusal is worse than nothing if Frama-C ever stops emitting the field. It
/// is not: the input is the whole fetchGoals table, so an unowned or
/// marker-scoped entry left there by an earlier run counts once for every
/// profiled target afterwards, and one such entry can carry an emptied target
/// over its floor. That is the case this check exists for, so the direction to
/// fail in is the loud one. If the field ever does disappear, every profiled
/// run refuses at once and says which functions it counted, which is a bug
/// report rather than a silent pass.
pub fn goals_owned_by(goals: &[serde_json::Value], functions: &[String]) -> usize {
    goals
        .iter()
        .filter_map(crate::mcp::server::wpclass::goal_owner_name)
        .filter(|owner| functions.iter().any(|wanted| wanted == owner))
        .count()
}

/// Whether a call names the same functions the profile declares.
///
/// Lifted out of apply_verify_profile to be testable independently of a live
/// server.
pub fn profile_covers_exactly(requested: &[String], declared: &[String]) -> bool {
    let requested: BTreeSet<&str> = requested.iter().map(String::as_str).collect();
    let declared: BTreeSet<&str> = declared.iter().map(String::as_str).collect();
    requested == declared
}

/// Whether the main project was loaded with the inputs a profile declares.
///
/// An empty source list means the profile does not constrain sources; the
/// other fields are exactly the defaults `reload_project` applies from it.
pub fn profile_matches_loaded_project(
    profile: &crate::state::VerificationProfile,
    files: &[String],
    options: &ProjectLoadOptions,
) -> bool {
    // A compilation database supplies per-file flags this server never sees, so
    // a database-backed load is not described by the profile whatever the
    // fields below say. Refusing it is the only honest answer: the alternative
    // is calling a run evidence about a target while the flags it actually ran
    // under came from somewhere the profile does not reach. Destructured
    // exhaustively, for the reason given on ProjectLoadOptions. The profile
    // side stays field by field on purpose: its Option fields mean "unset, do
    // not constrain", which no derived equality can express.
    let ProjectLoadOptions {
        include_paths,
        defines,
        force_includes,
        machdep,
        compilation_database,
        rte,
        isystem_paths,
        nostdinc,
        unsigned_rte_skipped,
        pointer_rte_requested,
        builtin_models,
        inline_calls,
    } = options;

    compilation_database.is_none()

        // A legacy profile has no way to declare inlining, so a load that
        // inlines is not described by one. Recipes carry their own evidence.
        && inline_calls.is_empty()
        && (profile.sources.is_empty() || profile.sources == files)
        && &profile.include_paths == include_paths
        && &profile.defines == defines
        && &profile.force_includes == force_includes
        && &profile.machdep == machdep

        // -wp-rte decides which obligations exist at all, so a load without it
        // gives a strictly smaller set and is a different program to prove.
        // Unset means the profile does not speak to it, and only a profile that
        // does can be proof evidence, which the evidence gate enforces.
        && profile.rte.is_none_or(|want| want == *rte)
        && profile.rte_unsigned.is_none_or(|want| want != *unsigned_rte_skipped)
        && profile.rte_pointer.unwrap_or(false) == *pointer_rte_requested
        && profile.builtin_models.unwrap_or(false) == builtin_models.is_some()

        // Compared exactly, like the three lists above it and unlike the two
        // Option flags beside it. It was briefly loosened to treat an empty
        // list as "unset", for symmetry with nostdinc, and that was the wrong
        // symmetry: rte and nostdinc are Option, so they can say "unset", while
        // a Vec cannot, and the evidence gate requires the two flags but not
        // this list. A profile omitting it would therefore have matched a load
        // carrying any -isystem at all, and run_wp would have labelled that run
        // as the target's evidence under a load identity that is not the
        // target's. Omission means the target passes no -isystem, which is what
        // include_paths and defines have always meant here.
        && &profile.isystem_paths == isystem_paths
        && profile.nostdinc.is_none_or(|want| want == *nostdinc)
}

/// What a WP run resolved as its subject, before any proof is scheduled.
///
/// decl_markers is what startProofs is handed and is the prop selection when
/// there was one, so the two are kept side by side rather than the caller
/// having to remember which won.
struct WpProofTargets {
    targets: Vec<crate::state::FunctionInfo>,
    rte_guarded: Vec<String>,
    decl_markers: Option<Vec<String>>,
    prop_selection: Option<Vec<String>>,
}

/// What run_evidence_gates is asked about, as one value.
///
/// A struct rather than eight positional arguments, for the reason
/// PrintedAstProbe and SmokeProbeRequest are: they describe a single check
/// call and travel together from its one caller.
pub struct RunEvidenceInputs<'a> {
    pub wanted: WantedAnalyses,
    pub requested_smoke: bool,
    pub rte: bool,
    pub narrowed_by_prop: Option<&'a str>,
    pub messages: &'a [serde_json::Value],
    pub messages_truncated: bool,
    pub wp: &'a serde_json::Value,
    pub wp_goals: &'a serde_json::Value,
}

/// What those gates found, plus the two diagnoses the payload reports.
///
/// The diagnoses come back rather than being written here, because
/// check_payload reports them whether or not they made the run incomplete: a
/// backend anomaly no goal was waiting on is still worth showing.
pub struct RunEvidenceGates {
    pub gaps: Vec<serde_json::Value>,
    pub backend_diagnosis: serde_json::Value,
    pub memory_model: serde_json::Value,
    pub anomaly_left_goals_unjudged: bool,
}

/// Shorten a built check payload for a summary response: hypotheses in
/// VALID_UNDER_HYP entries and the goal lists of the receipts. Everything the
/// verdict read was read before this runs.
fn trim_check_payload_for_summary(payload: &mut serde_json::Value) {
    // get_mut, not indexing: indexing an absent key for writing would add it
    // as null.
    if let Some(incomplete) = payload.get_mut("incomplete") {
        slim_valid_under_hyp(incomplete);
    }
    // "wp" carries the run_wp receipt, a second copy of the goal list.
    // pointer_mut, because indexing a null "wp" for writing would turn it into
    // an object.
    for pointer in ["/proof_receipt", "/wp/proof_receipt"] {
        if let Some(receipt) = payload.pointer_mut(pointer) {
            trim_receipt_goals(receipt);
        }
    }
}

impl FramaCMcpServer {
    /// The axioms and lemmas a WP-only run assumed, judged from the property
    /// table. EVA not requested leaves eva_alarms null, and with it the trusted
    /// base, so the table is read here and its gaps appended to incomplete. A
    /// failed read is an error, never a verdict without the audit. Returns the
    /// table so the receipt reads it in place of the null eva_alarms, or None
    /// when this is not a WP-only run.
    async fn wp_only_assumption_audit(
        &self,
        wanted: WantedAnalyses,
        function: Option<&str>,
        wp_goals: &serde_json::Value,
        audit_lemmas: bool,
        incomplete: &mut Vec<serde_json::Value>,
    ) -> Result<Option<serde_json::Value>, McpError> {
        if !wanted.wp || wanted.eva {
            return Ok(None);
        }
        let table = self.eva_alarms_payload(function, None, None).await?;
        incomplete.extend(unreviewed_assumption_gaps(&table, wp_goals, audit_lemmas));
        Ok(Some(table))
    }
}

#[tool_router(router = analysis_router, vis = "pub(crate)")]
impl FramaCMcpServer {
    fn expand_eva_profile(
        params: RunEvaParams,
    ) -> Result<(RunEvaParams, serde_json::Value), McpError> {
        let Some(profile) = params.profile.clone() else {
            return Ok((params, json!(null)));
        };
        let defaults = match profile.as_str() {
            "fast" => RunEvaParams {
                profile: None,
                precision: Some(0),
                main_function: None,
                slevel: Some(0),
                ilevel: Some(2),
            },
            "default" => RunEvaParams {
                profile: None,
                precision: None,
                main_function: None,
                slevel: None,
                ilevel: None,
            },
            "deep" => RunEvaParams {
                profile: None,
                precision: Some(2),
                main_function: None,
                slevel: Some(64),
                ilevel: Some(128),
            },
            _ => {
                return Err(McpError::invalid_params(
                    "profile must be one of: fast, default, deep",
                    None,
                ));
            }
        };
        Ok((
            RunEvaParams {
                profile: None,
                precision: params.precision.or(defaults.precision),
                main_function: params.main_function.or(defaults.main_function.clone()),
                slevel: params.slevel.or(defaults.slevel),
                ilevel: params.ilevel.or(defaults.ilevel),
            },
            json!({
                "name": profile,
                "defaults": {
                    "precision": defaults.precision,
                    "main_function": defaults.main_function,
                    "slevel": defaults.slevel,
                    "ilevel": defaults.ilevel,
                },
            }),
        ))
    }

    /// Configure EVA, compute, and read back what it actually ran with.
    ///
    /// The caller holds main_eva_lock. It is taken in check_eva_step rather
    /// than here because the transaction does not end at this function: the
    /// alarms belong to the same run, and a guard released on return would let
    /// a concurrent check recompute between the readback and the alarm fetch,
    /// pairing one run's settings with another run's alarms. That is the same
    /// torn-receipt failure this lock exists to stop, one call further out.
    async fn run_eva_payload(&self, params: RunEvaParams) -> Result<serde_json::Value, McpError> {
        let requested_profile = params.profile.clone();
        let (params, profile) = Self::expand_eva_profile(params)?;
        let mut frama_c_options = Vec::new();
        // Set optional parameters before compute.
        if let Some(precision) = params.precision {
            (self.require_client().await?)
                .set("kernel.parameters.setEvaPrecision", json!(precision))
                .await
                .map_err(McpError::from)?;
            frama_c_options.push("-eva-precision".to_string());
            frama_c_options.push(precision.to_string());
        }
        // Set on every EVA run, both ways, rather than only where a caller
        // named one. The kernel's -main is sticky and reload_files_in_place
        // does not respawn when the files and options are unchanged, so a
        // value written for one call survived into the next: measured on a
        // two-function file, check{files} alone is proved with 6 goals, while
        // the same call after check{function:"g", want:["eva"]} comes back
        // incomplete with 4 and WP_VERIFICATION_SKIPPED, WP having refused "g"
        // as a recursive entry point. That path never reaches check_wp_step,
        // which is where the reset used to live, so the reset has to be here
        // where the value is produced. A call that names no function means the
        // default entry point, and saying so costs one request.
        let main_fn = params.main_function.as_deref().unwrap_or("main");
        (self.require_client().await?)
            .set("kernel.parameters.setMain", json!(main_fn))
            .await
            .map_err(McpError::from)?;

        // Recorded only when the caller asked, because frama_c_options is what
        // this call requested rather than what the kernel now holds.
        if let Some(ref requested) = params.main_function {
            frama_c_options.push("-main".to_string());
            frama_c_options.push(requested.clone());
        }

        // Set both ways on every run, for the reason setMain is: the kernel
        // keeps it. An entry other than main started from the initializers is
        // analyzed as if no other function ran first, which is not what a
        // scoped check means. Measured: "f() { a[g] = 1; }" with main calling
        // "set(42)" first gives 0 alarms under -main f and 2 out-of-bounds
        // alarms under -main f -lib-entry.
        let lib_entry = eva_lib_entry(main_fn);
        (self.require_client().await?)
            .set("kernel.parameters.setLibEntry", json!(lib_entry))
            .await
            .map_err(McpError::from)?;
        if lib_entry {
            frama_c_options.push("-lib-entry".to_string());
        }
        if let Some(slevel) = params.slevel {
            (self.require_client().await?)
                .set("kernel.parameters.setEvaSlevel", json!(slevel))
                .await
                .map_err(McpError::from)?;
            frama_c_options.push("-eva-slevel".to_string());
            frama_c_options.push(slevel.to_string());
        }
        if let Some(ilevel) = params.ilevel {
            (self.require_client().await?)
                .set("kernel.parameters.setEvaIlevel", json!(ilevel))
                .await
                .map_err(McpError::from)?;
            frama_c_options.push("-eva-ilevel".to_string());
            frama_c_options.push(ilevel.to_string());
        }

        let client = self.require_client().await?;
        let protocol_diagnostics = exec_eva_compute(&client).await.map_err(McpError::from)?;
        let effective_options = read_effective_eva_options(&client).await;
        let comp_state = get_eva_computation_state(&client)
            .await
            .map_err(McpError::from)?;
        let stats = get_eva_program_stats(&client)
            .await
            .map_err(McpError::from)?;

        // Only a computed run counts. EVA swallows its own abort and answers
        // the compute request successfully, so marking completion on return
        // told every later progress payload that an analysis which never
        // started had finished. Cleared otherwise: the setMain and
        // setLibEntry writes above invalidate the previous results, so a
        // completion recorded by an earlier run no longer describes them.
        {
            let mut state = self.state.write().await;
            if comp_state.as_str() == Some("computed") {
                state.set_eva_completed();
            } else {
                state.eva_completed = false;
            }
        }

        Ok(json!({
            "computation_state": comp_state,
            "program_stats": stats,
            "frama_c_options": frama_c_options,
            "effective_options": effective_options,
            "frama_c_protocol": protocol_diagnostics,
            "requested_options": {
                "profile": requested_profile,
                "precision": params.precision,
                "main_function": params.main_function,
                "slevel": params.slevel,
                "ilevel": params.ilevel,
            },
            "profile": profile,
        }))
    }

    pub async fn get_callgraph_payload(&self) -> Result<serde_json::Value, McpError> {
        (self.require_client().await?)
            .exec(
                "plugins.callgraph.compute",
                json!(null),
                Duration::from_secs(60),
            )
            .await
            .map_err(McpError::from)?;
        let graph = (self.require_client().await?)
            .get("plugins.callgraph.getCallgraph", json!(null))
            .await
            .map_err(McpError::from)?;

        Ok(graph)
    }

    async fn compute_topological_order(
        &self,
        _params: Parameters<ComputeTopologicalOrderParams>,
    ) -> Result<CallToolResult, McpError> {
        self.ensure_callgraph_cached().await?;

        let state = self.state.read().await;

        let (vertices, edges) = state.callgraph_by_name();

        // Defined set minus library declared-only callgraph vertices;
        // verification_order must contain only defined functions.
        let defined: std::collections::HashSet<String> = state
            .functions
            .iter()
            .filter(|(_, f)| f.defined)
            .map(|(name, _)| name.clone())
            .collect();

        drop(state);

        // Level 0 is the leaf SCCs, so ascending level is bottom-up
        // verification order.
        let levels = crate::topo::compute_topological_order(&vertices, &edges);

        let (verification_order, scc_groups) =
            crate::topo::flatten_levels_to_vo_scc(&levels, &defined);

        // Seed goes into server-owned in-memory project state.
        {
            let mut w = self.state.write().await;
            let ps = w.project_state_mut();
            ps.verification_order = verification_order.clone();
            ps.scc_groups = scc_groups.clone();
        }

        // Return the VO + scc_groups of server seed (the agent is no longer
        // built, and the results are read-only for display/reporting)
        Ok(json_result(serde_json::json!({
            "verification_order": verification_order,
            "scc_groups": scc_groups,
        })))
    }

    async fn get_ready_functions(
        &self,
        Parameters(p): Parameters<GetReadyFunctionsParams>,
    ) -> Result<CallToolResult, McpError> {
        self.ensure_callgraph_cached().await?;
        let state = self.state.read().await;

        let (vertices, edges) = state.callgraph_by_name();
        drop(state);

        let ready =
            crate::topo::compute_ready_functions(&vertices, &edges, &p.done, &p.in_progress);

        Ok(json_result(json!(ready)))
    }

    #[tool(
        description = "Compile the loaded project with E-ACSL instrumentation, run the produced executable with optional args, and return runtime counterexample output. \
        This EXECUTES the code under analysis with your privileges; do not call it on source you do not trust."
    )]
    async fn run_e_acsl(
        &self,
        Parameters(params): Parameters<RunEAcslParams>,
    ) -> Result<CallToolResult, McpError> {
        // Before the project check: a request naming an executable this server
        // will not run is malformed whatever the session state is, and checking
        // it first is what makes the guard reachable without a Frama-C. Not
        // inside run_e_acsl_counterexample, which keeps taking any name,
        // because the only coverage its compile and run legs have is a unit
        // test that drives them with a stub wrapper.
        if let Some(tool) = params.tool.as_deref() {
            require_known_e_acsl_tool(tool)?;
        }

        let loaded = self
            .main_frama_c_state
            .lock()
            .await
            .as_ref()
            .map(|state| (state.files.clone(), state.project_options.clone()));
        let Some((files, project_options)) = loaded else {
            return Err(no_project_loaded_error());
        };

        // E-ACSL instruments whatever paths it is handed, and these are the
        // paths the project was loaded from. Annotations injected this session
        // live in the AST only, so reaching them means printing the AST to a
        // file first; no request instruments in place. The printed AST outlives
        // this call on purpose: it is reported as `instrumented` and callers
        // read it back to see what E-ACSL was given, which is the only thing
        // that still means anything where e-acsl-gcc cannot run. Parking the
        // guard on the server keeps it alive and drops the previous one, so a
        // session holds one of these rather than one per call.
        //
        // Held locally until the run below is over, and parked only after.
        // Parking it before means a second concurrent run_e_acsl replaces the
        // entry, drops this call's guard, and deletes the directory that
        // e-acsl-gcc is compiling from; nothing serializes the two, since the
        // Frama-C client lock is released before the wrapper is spawned.
        //
        // One slot, so the contract on the reported path is that it is readable
        // until the next use_current_ast call, not forever. Two overlapping
        // calls still end with one directory, and the caller that returned
        // first can find its path gone. That is the contract this always had,
        // when the path was one fixed name rewritten on every call, and it is
        // strictly better now, since the file is no longer replaced underneath
        // a reader by a run for a different session. Keeping every outstanding
        // response's directory alive instead would be unbounded, and the path
        // exists to be read back once, not held.
        let use_current_ast = params.use_current_ast.unwrap_or(false);
        let (files, ast_dir_guard) = if use_current_ast {
            let (path, guard) = self.write_current_ast_source().await?;
            (vec![path], Some(guard))
        } else {
            (files, None)
        };

        let mut result = run_e_acsl_counterexample(
            &self.frama_c_path,
            &files,
            &project_options,
            params.driver.as_deref(),
            params.args.as_deref().unwrap_or(&[]),
            params.timeout_seconds.unwrap_or(60),
            params.tool.as_deref(),
        )
        .await;
        result["instrumented"] = json!(files);
        result["use_current_ast"] = json!(use_current_ast);
        if let Some(guard) = ast_dir_guard {
            *self.current_ast_dir.lock().await = Some(guard);
        }
        Ok(json_result(result))
    }

    /// Write the loaded AST, annotations and all, to a file E-ACSL can read.
    ///
    /// `plugins.ast-utils.printSource` is the request `context {want:
    /// ["source"]}` serves, so its output is the whole project as one
    /// translation unit that round-trips through the C front end.
    async fn write_current_ast_source(&self) -> Result<(String, tempfile::TempDir), McpError> {
        let client = self.require_client().await?;
        let source = client.print_source().await.map_err(McpError::from)?;
        if source.trim().is_empty() {
            return Err(McpError::internal_error(
                "printSource returned nothing, so there is no AST to instrument",
                None,
            ));
        }
        write_ast_source_file(&source, "frama-c-mcp-e-acsl-ast-")
    }

    /// The EVA half of one check: the run, then the alarms it left.
    ///
    /// A step that errors becomes a payload rather than an early return,
    /// because check reports what did not run in incomplete[] and a caller
    /// needs the other half either way.
    async fn check_eva_step(
        &self,
        eva_params: RunEvaParams,
        function: Option<&str>,
    ) -> (serde_json::Value, serde_json::Value) {
        // Held across the whole EVA half: configure, compute, readback, and the
        // alarms. EVA's parameters and its results are both process-global
        // while the client mutex covers one request, so two checks that
        // interleave produce a payload whose effective_options came from one
        // run and whose alarms came from the other, under one receipt. Ending
        // the guard when run_eva_payload returned left exactly that window.
        //
        // Ordered after main_wp_lock, never before. This site holds only eva,
        // so it adds no edge; see the lock order on FramaCMcpServer.
        let _eva_op_guard = self.main_eva_lock.lock().await;
        let eva = match self.run_eva_payload(eva_params).await {
            Ok(payload) => payload,
            Err(error) => check_step_error(&error),
        };
        let alarms = match self.eva_alarms_payload(function, None, None).await {
            Ok(payload) => payload,
            Err(error) => check_step_error(&error),
        };
        (eva, alarms)
    }

    /// The WP half of one check: the proof run, then the goals it left.
    ///
    /// Takes its parameters by value because run_wp consumes them and nothing
    /// below check reads them again.
    async fn check_wp_step(
        &self,
        wp_params: RunWpParams,
        function: Option<&str>,
        keep_full_receipt: bool,
    ) -> (serde_json::Value, serde_json::Value) {
        // run_wp puts the entry point and -lib-entry back before proving; see
        // reset_wp_entry_state for why it is there rather than here.
        let mut wp = match self.run_wp(Parameters(wp_params)).await {
            Ok(result) => tool_result_json(result),
            Err(error) => check_step_error(&error),
        };
        // A failed call or a batch subprocess cannot supply fresh socket rows.
        if check_step_failed(&wp) || super::wpcli::is_isolated_wp_run(&wp) {
            return (wp, serde_json::Value::Null);
        }
        if keep_full_receipt {
            self.restore_full_wp_receipt(&mut wp).await;
        }
        let goals = match self.wp_goals_payload(function, None, None).await {
            Ok(payload) => payload,
            Err(error) => check_step_error(&error),
        };
        (wp, goals)
    }

    /// Put back the goal list run_wp trimmed from a large run's receipt. A direct
    /// run_wp caps its response, but check with detail "full" promises every
    /// goal, and the session holds the whole body under the receipt's sha256.
    /// Left as is when the receipt is not trimmed or the body is gone.
    async fn restore_full_wp_receipt(&self, wp: &mut serde_json::Value) {
        let Some(receipt) = wp.get_mut("proof_receipt").filter(|r| r.get("goals_trimmed").is_some()) else {
            return;
        };
        let Some(sha) = receipt.get("sha256").and_then(|value| value.as_str()) else {
            return;
        };
        if let Some(full) = self.state.read().await.receipt_body(sha) {
            *receipt = full.clone();
        }
    }

    /// The payload for a check whose project would not load.
    ///
    /// Nothing ran, so every analysis field is null and incomplete[] carries
    /// the reason. It still gets a receipt: a caller comparing two runs needs
    /// to see that this one analyzed nothing, rather than find a missing
    /// receipt and guess.
    async fn check_reload_failed_payload(
        &self,
        error: &McpError,
        rte: Option<bool>,
        function: Option<&str>,
        wanted: WantedAnalyses,
        receipt_files: Vec<String>,
        temporary_source_dir: Option<String>,
    ) -> serde_json::Value {
        let reload = check_step_error(error);
        let eva = serde_json::Value::Null;
        let eva_alarms = serde_json::Value::Null;
        let wp = serde_json::Value::Null;
        let wp_goals = serde_json::Value::Null;
        let incomplete = check_incomplete_items(
            Some(rte.unwrap_or(true)),
            &reload,
            &eva,
            &eva_alarms,
            &wp,
            &wp_goals,
            wanted,
        );

        // The path that needs the diagnostics most. A preprocessing failure or
        // an ACSL type error is exactly what fails a reload, and reporting the
        // error alone leaves the caller with "it failed" and no line to look
        // at. Best effort: if the reload failed because there is no client at
        // all, there is nothing to drain and the error itself is the whole
        // story.
        let (messages, messages_truncated) = match self.require_client().await {
            Ok(client) => drain_messages(&client).await,
            Err(_) => (Vec::new(), false),
        };
        let mut payload = json!({
            "schema": CHECK_SCHEMA,
            "verdict": "incomplete",

            // Nothing was analyzed, so no pointer formation was checked.
            "rte_coverage": crate::mcp::server::rte_coverage(false),
            "incomplete_guidance": incomplete_guidance(&incomplete),
            "incomplete": incomplete,

            // Null rather than absent, and null rather than "summary": the
            // reload failed, so nothing was summarized and there is no honest
            // value. One field set across both paths is what lets a consumer
            // branch on it at all.
            "detail": null,
            "reload": reload,
            "eva": eva,
            "eva_alarms": eva_alarms,
            "wp": wp,
            "wp_goals": wp_goals,

            // Null for the same reason as "detail" above: WP never ran, so
            // there is no message stream to have found an anomaly in. The field
            // is present because the two build sites carry one field set, which
            // check_returns_one_field_set_on_both_paths freezes.
            "wp_backend_diagnosis": null,

            // Present on this path too, and in the same position, for the
            // reason "detail" above is null rather than absent. Saying why
            // rather than reporting an empty hypothesis list: nothing was
            // proved here, so there is no assumption for a proof to own, and a
            // reader branching on this key needs "did not run" and "found
            // nothing" to look different.
            "memory_model_probe": probe_absent("the reload failed, so nothing was proved", true),
            "contract_mutant_probe": serde_json::Value::Null,
            "assumed_definitions": assumed_definitions(Err(
                "the reload failed, so there is no program to read".to_string(),
            )),
            "established": established_by_target(&serde_json::Value::Null, &incomplete),
            "messages": messages,
            "messages_truncated": messages_truncated,
            "recommended_next_call": {
                "tool": "reload_project",
                "args": {},
                "reason": "check could not reload the requested input, so EVA/WP were not run.",
            },
            "temporary_source_dir": temporary_source_dir,
        });
        let receipt = self
            .proof_receipt(None, ProofReceiptRequest {
                tool: "check",
                source_files: receipt_files,
                wp_config: serde_json::Value::Null,
                eva_config: eva_config_absent("reload_failed"),
                goals: &[],
                stable_scope: function,
                goals_status_source: "not_run_reload_failed",
                reported: json!({
                    "verdict": payload["verdict"].clone(),
                    "incomplete": incomplete_digest(&payload["incomplete"]),
                }),
                // No goals, so nothing to discriminate.
                properties: &HashMap::new(),

                // The reload failed, so there is no AST to have printed.
                ast_source: None,
                ast_digest: None,
            })
            .await;
        payload["proof_receipt"] = receipt;
        payload
    }

    /// Which RTE setting check loads under.
    ///
    /// The caller wins, then the named profile, then check's own default of on.
    /// Settled here rather than left to reload_project, which resolves an unset
    /// rte through the profile and then to false. That is the right default for
    /// a load and the wrong one for check: a profile silent on rte would turn
    /// RTE off the moment a target was named, and quietly shrink the obligation
    /// set check reports against. Nothing requires a profile used by check to
    /// state rte; the gate that does is run_wp's.
    async fn check_rte_setting(&self, requested: Option<bool>, profile: Option<&str>) -> bool {
        if let Some(rte) = requested {
            return rte;
        }
        let Some(name) = profile else {
            return true;
        };

        // Through verify_profile_named, which is where both tools taking a
        // verify_profile resolve one. An unknown name answers with check's own
        // default here and is refused by reload_project a moment later, which
        // is the call that owns that message.
        self.verify_profile_named(name)
            .await
            .ok()
            .and_then(|profile| profile.rte)
            .unwrap_or(true)
    }

    /// What this run is about to prove, and what the last one proved.
    ///
    /// Read under the WP lock and in one place, because every field here is a
    /// property of the project as it stands at the moment the lock was taken.
    /// Split out of run_wp when that function passed the length ceiling: the
    /// block answers from the session state alone, touching no client, no
    /// proof and no response, which is the independent sub-unit the ceiling
    /// exists to find.
    ///
    /// Read here and written after the proofs are scheduled, not before. A run
    /// that fails in configuration or in target resolution never reached WP, so
    /// recording its model would make the next abort blame a change from a
    /// model this process never used.
    async fn wp_run_subject(&self, params: &RunWpParams) -> Result<WpRunSubject, McpError> {
        let requested_model = params
            .model
            .clone()
            .unwrap_or_else(|| default_wp_model().to_string());

        let main_state = self.main_frama_c_state.lock().await;
        let state = main_state.as_ref().ok_or_else(no_project_loaded_err)?;
        Ok(WpRunSubject {
            rte_enabled: state.project_options.rte,
            source_files: state.files.clone(),

            // The whole struct, not the one or two fields the probe ends up
            // using. memory_model_probe_over_printed_ast narrows it through
            // printed_source_options, whose exhaustive destructure is a compile
            // error when a field is added, and only machdep survives from here
            // onto the probe's command line; that function records why each of
            // the others is dropped. Taken in the block that already reads the
            // state under the WP lock, so it describes the program this run
            // proved rather than whatever is loaded when the probe gets to run.
            project_options: state.project_options.clone(),

            // The model this process last proved under, kept only when it
            // differs from the one asked for now. None covers both "first run
            // in this process" and "same model again", which are exactly the
            // two cases an abort must not be blamed on.
            changed_from: state
                .wp_model_used
                .clone()
                .filter(|previous| *previous != requested_model),
            requested_model,
        })
    }

    /// Probe the AST this run proved, then digest that same print into the
    /// receipt.
    ///
    /// One method because both proving paths do the identical three steps in
    /// the identical order, and the middle one exists only to carry the print
    /// from the first to the third: probe, record the probe, build the receipt
    /// over the bytes the probe was run on. Written out at both call sites, the
    /// Option that carries the print read as a value either might use, when in
    /// fact neither does anything with it but pass it along.
    pub(crate) async fn attach_probe_and_receipt(
        &self,
        args: ProbeAndReceipt<'_>,
    ) -> Result<(), McpError> {
        let ProbeAndReceipt {
            client,
            response,
            project_options,
            rte,
            probe_functions,
            temp_dir_prefix,
            source_files,
            wp_goals,
            report_function,
            smoke,
        } = args;

        let (probe, smoke_probe, printed_source) = self
            .memory_model_probe_over_printed_ast(
                client,
                response,
                PrintedAstProbe {
                    project_options,
                    rte,
                    functions: probe_functions,
                    temp_dir_prefix,
                    smoke,
                },
            )
            .await;
        response["memory_model_probe"] = probe;
        if let Some(smoke_probe) = smoke_probe {
            response["smoke_probe"] = smoke_probe;
        }
        if rte {
            let (findings, unavailable) = match client
                .get("plugins.ast-utils.getGuaranteedRte", json!(probe_functions))
                .await
            {
                Ok(serde_json::Value::Array(findings)) => (findings, None),
                Ok(_) => (Vec::new(), Some("Invalid guaranteed RTE response from ast-utils.".into())),
                Err(error) => (Vec::new(), Some(error.to_string())),
            };
            if let Some(gap) = rte_diagnostic_gap(findings, unavailable) {
                response["rte_diagnostic_gap"] = gap;
            }
        }

        self.attach_run_wp_receipt(
            client,
            response,
            source_files,
            wp_goals,
            report_function,
            printed_source.as_deref(),
        )
        .await
    }

    /// Probe the AST a run actually proved, and hand back the print it used.
    ///
    /// Annotations reach Frama-C through execAddAnnotation and the ghost
    /// insertions, and none of them writes the source back: a sandbox's
    /// sandbox.c is written once, at creation, and a main-project file is never
    /// written at all. So the files on disk are the program as it was before
    /// this session injected anything, and a probe pointed at them answers "no
    /// hypotheses" for a proof that rested on a separation an injected contract
    /// introduced. That is the false clean the payload exists to rule out, and
    /// it is the shape the CEGIS loop runs in: inject, then run_wp, with no
    /// reload between. printSource prints the live AST instead, annotations and
    /// RTE assertions included, as one translation unit that round-trips
    /// through the C front end.
    ///
    /// The returned source is the same text, for a caller that also needs to
    /// digest it. One print serves both, which is not only cheaper than two
    /// sixty-second requests but is what makes the digest and the probe
    /// describe one AST rather than two prints with a window between them.
    ///
    /// A print that fails becomes a probe that did not run. Falling back to the
    /// files on disk would be the same wrong answer arrived at more slowly.
    ///
    /// Both proving paths call this, so the sandbox cannot drift from the main
    /// project on what "the AST that was proved" means. It narrows the options
    /// through printed_source_options itself rather than trusting each caller
    /// to, because that function exists to make a field added to
    /// ProjectLoadOptions a compile error, and a guarantee a caller can skip is
    /// not one: the sandbox passed its options straight through and would have
    /// gone on doing so.
    pub(crate) async fn memory_model_probe_over_printed_ast(
        &self,
        client: &FramaCClient,
        response: &serde_json::Value,
        probe: PrintedAstProbe<'_>,
    ) -> (serde_json::Value, Option<serde_json::Value>, Option<String>) {
        let PrintedAstProbe {
            project_options,
            rte,
            functions,
            temp_dir_prefix,
            smoke,
        } = probe;

        // The smoke probe shares every early exit below, with the same reason,
        // because it needs the same printed AST on disk.
        let absent = |reason: &str| smoke.then(|| json!({"ran": false, "reason": reason}));
        let source = match client.print_source().await {
            Ok(source) if !source.trim().is_empty() => source,
            Ok(_) => {
                let reason = "printSource returned nothing, so there is no AST to probe";
                return (probe_absent(reason, false), absent(reason), None);
            }
            Err(error) => {
                let reason = format!("printSource failed: {error}");
                return (probe_absent(reason.clone(), false), absent(&reason), None);
            }
        };

        // Asked before the AST is written out, and after it is printed. A run
        // with no target the probe can name has its answer already, so writing
        // a whole AST to disk for it is work for a known result; the print
        // itself still has to happen, because the receipt digests those bytes
        // whether or not a probe follows.
        //
        // An empty list means "no target this probe could describe" rather than
        // "the whole file". Nothing asks for a whole-file probe: an unscoped
        // run passes every defined function by name, so falling through to an
        // unrestricted frama-c would attribute some other function's separation
        // to a run that never proved it.
        if functions.is_empty() {
            let reason = "the run named no defined function for the probe to describe";
            return (probe_absent(reason, true), absent(reason), Some(source));
        }

        // Bounded by the same semaphore as every other extra front end this
        // server starts. parse_probe_slots exists because a Frama-C front end
        // is a few hundred megabytes and what matters is how many exist at
        // once; a probe per run_wp is exactly that, and a sandbox scope can
        // have max_sandboxes of them in flight, each already holding its own
        // process. Taken before the file is written so a waiter is not also
        // holding a temp directory of printed AST open for the length of the
        // wait, which is what a permit taken after the write costs.
        let _probe_slot = self.parse_probe_slots.clone().acquire_owned().await.ok();

        // The guard lives to the end of this function, which is past the await
        // below, so the file is still there while frama-c reads it.
        let (path, _dir) = match write_ast_source_file(&source, temp_dir_prefix) {
            Ok(written) => written,

            // The print itself succeeded, so it still travels: the digest wants
            // those bytes and only the probe needed them on disk. Answering
            // None here made a failure to create a temp directory cost the
            // caller a second sixty-second printSource.
            Err(error) => {
                let reason = format!("the printed AST could not be written: {error}");
                return (probe_absent(reason.clone(), false), absent(&reason), Some(source));
            }
        };

        // Read once for both probes. They describe the same run over the same
        // printed AST and differ only in what they ask WP to do, so a value
        // that reached one and not the other would be a probe answering about
        // a configuration nothing ran under.
        let probe_options = printed_source_options(project_options);
        let probe_model = response
            .pointer("/effective_wp_config/model")
            .and_then(|value| value.as_str());
        let probe_prop = response
            .pointer("/effective_wp_config/prop/effective")
            .and_then(|value| value.as_str());

        let probe = run_wp_memory_model_probe(
            &self.frama_c_path,
            std::slice::from_ref(&path),
            &probe_options,
            rte,
            probe_model,
            functions,
            probe_prop,
        )
        .await;

        // While the printed file still exists: its guard is dropped on return.
        let smoke_probe = if smoke {
            Some(
                run_wp_smoke_probe(
                    &self.frama_c_path,
                    SmokeProbeRequest {
                        files: std::slice::from_ref(&path),
                        project_options: &probe_options,
                        rte,
                        model: probe_model,
                        functions,
                        dead_call: true,
                        native_defaults: false,
                        run: &response["effective_wp_config"],
                    },
                )
                .await,
            )
        } else {
            None
        };
        (probe, smoke_probe, Some(source))
    }

    /// What WP assumed about the memory model on this run, or why nobody asked.
    ///
    /// A reader, not a prober, despite the name it kept. run_wp runs the probe
    /// inside the lock that makes its inputs agree with the goals, so this
    /// takes the answer off the wp payload and supplies only the two cases
    /// there is no payload for: the caller wanted no WP, and WP did not finish.
    ///
    /// Every arm says why rather than answering with an empty hypothesis list,
    /// because "nothing was assumed" and "nobody looked" are the two answers
    /// this whole payload exists to keep apart. An empty list under ran: false
    /// would collapse them.
    pub async fn memory_model_probe(
        &self,
        wanted: WantedAnalyses,
        wp: &serde_json::Value,
    ) -> serde_json::Value {
        if !wanted.wp {
            return probe_absent("check did not run WP", true);
        }
        if wp.get("ok").and_then(|ok| ok.as_bool()) == Some(false) {
            return probe_absent("WP did not complete", true);
        }

        // The run's own answer, and the only one. run_wp probes under the WP
        // lock with the files and options it proved from, so nothing this
        // function could reconstruct would be more exact, and a second probe
        // would cost a second frama-c process per check.
        //
        // This used to rebuild the arguments from the run's receipt and probe
        // again. That path is unreachable now, and unreachable code that looks
        // like a fallback is worse than none: a reader takes it for a case that
        // happens. If a WP payload ever arrives without the key, that is a
        // build whose run_wp did not probe, and saying so is the honest answer
        // rather than quietly probing on its behalf under arguments this side
        // of the lock cannot vouch for.
        match wp.get("memory_model_probe") {
            Some(probe) if !probe.is_null() => probe.clone(),

            // Not a nothing_was_proved case: WP ran, and only the reading is
            // missing, which is exactly the gap the unchecked code reports.
            _ => probe_absent("the WP run reported no memory-model probe", false),
        }
    }

    /// The calls run_wp answers without proving anything on the main instance.
    ///
    /// Three of them, and each returns a whole alternative answer rather than a
    /// step, which is why they are gathered here instead of reading as stages
    /// of the transaction below. A sandbox target is a different instance; a
    /// sandbox target with a verify_profile is a category error, since a
    /// profile labels proofs of the loaded main project and a sandbox proof is
    /// not target evidence; and a cancel is the way out of a run rather than a
    /// run, which is why it is answered before the project lock and before any
    /// config, a caller reaching for it being by definition not in a position
    /// to satisfy preconditions.
    ///
    /// None means this is a main-instance proof and the caller should carry on.
    async fn run_wp_answered_without_a_main_run(
        &self,
        params: &RunWpParams,
    ) -> Option<Result<CallToolResult, McpError>> {
        match run_wp_target_scope(params) {
            Err(error) => return Some(Err(error)),
            Ok(RunWpScope::Sandbox) => {
                if params.verify_profile.is_some() {
                    return Some(Err(McpError::invalid_params(
                        "verify_profile only labels proofs of the loaded main project; sandbox proofs are not target evidence",
                        None,
                    )));
                }
                return Some(self.run_wp_on_sandbox(params).await);
            }
            Ok(RunWpScope::Main) => {}
        }
        if params.cancel == Some(true) {
            return Some(self.cancel_wp_queue().await);
        }
        None
    }

    /// Refuse a main-instance WP run while phase two owns the project.
    ///
    /// Asked twice by run_wp, once before it waits for the WP lock and once
    /// after: verify_program_step can set the flag while a run queues behind
    /// another, so the first answer is stale by the time the lock is held. The
    /// message is long enough that stating it twice made the second check read
    /// as a different rule.
    pub(super) async fn refuse_run_wp_while_project_locked(&self) -> Result<(), McpError> {
        if *self.project_locked.read().await {
            return Err(project_locked_error(
                "run_wp",
                "Project is locked. run_wp is blocked during Phase 2 to prevent state pollution. \
                 If you are in verify-function, pass sandbox-prefixed functions. \
                 Do NOT touch the main Frama-C instance. Call verify_program_step with lock_project=false first if this is the final main-project gate.",
            ));
        }
        Ok(())
    }

    /// The gaps that come from what this call asked for, not from what the
    /// analysis found.
    ///
    /// Both entries are answers to "what did the caller decline", which no
    /// goal, alarm or message can report: the goals they would have produced
    /// were never generated, so nothing downstream sees an absence. Grouped
    /// because they are the only two of that kind and because check_payload is
    /// against a hard length ceiling.
    async fn withheld_by_request_gaps(&self, rte: bool, prop: Option<&str>) -> Vec<serde_json::Value> {
        let mut gaps = Vec::new();
        let unsigned_skipped = self
            .main_frama_c_state
            .lock()
            .await
            .as_ref()
            .is_some_and(|state| state.project_options.unsigned_rte_skipped);
        if rte && unsigned_skipped {
            gaps.push(json!({
                "code": incomplete_code::RTE_REDUCED,
                "reason": "RTE ran without the unsigned overflow and downcast checks, so unsigned \
                           wraparound and narrowing were not checked.",
            }));
        }

        // A narrowed check is not a verdict about the file, and nothing else in
        // the list would say so. WP generates goals only for the selected
        // properties, so the ones it skipped cannot show up as GOAL_NOT_VALID
        // the way they do in a full run: measured on a file whose failing
        // assert is invisible under prop, check reported proved with zero goals
        // while the unnarrowed run reported incomplete. The verdict rule is
        // that proved means an empty incomplete[], so the entry is the fix.
        if let Some(prop) = prop {
            gaps.push(json!({
                "code": incomplete_code::CHECK_NARROWED_BY_PROP,
                "reason": "WP ran under a prop filter, so only the selected properties were \
                           attempted and this verdict does not cover the rest.",
                "prop": prop,
            }));
        }
        gaps
    }

    /// The gates that read this run's message stream and its external probes.
    ///
    /// Separate from check_incomplete_items, which reads goals and alarms:
    /// these four sources, the drain, the backend diagnosis, the smoke probe
    /// and the memory-model probe, are evidence about whether the analysis
    /// happened rather than about what it found, and they are the ones that
    /// fail closed when the evidence itself is missing. Lifted out of
    /// check_payload because that function is against a hard length ceiling
    /// and this band is the part of it with its own subject.
    pub async fn run_evidence_gates(&self, input: RunEvidenceInputs<'_>) -> RunEvidenceGates {
        let RunEvidenceInputs {
            wanted,
            requested_smoke,
            rte,
            narrowed_by_prop,
            messages,
            messages_truncated,
            wp: input_wp,
            wp_goals,
        } = input;
        let mut gaps: Vec<serde_json::Value> = Vec::new();
        let model = input_wp
            .pointer("/effective_wp_config/model")
            .and_then(|value| value.as_str());

        // Read from the drain above, because no goal carries it. A Why3 abort
        // stamps every affected goal FAILED and says why on the message stream
        // rather than in the record, so a run that only reads goals reports a
        // crashed backend as a wrong specification.
        let backend_diagnosis = wp_backend_diagnosis(messages, model);

        // An abort is only a gap when it left something unjudged. WP runs
        // Alt-Ergo, CVC5 and Z3 by default and keeps the first success, so one
        // prover's Why3 driver can crash on a goal another prover then proves.
        // Counting that as incomplete turns a fully proved run into
        // "incomplete" over a backend hiccup no goal is waiting on, which is
        // the same wrong answer in the other direction. The diagnosis is still
        // reported; only the verdict is left alone.
        let anomaly_left_goals_unjudged =
            wp_backend_anomaly_left_goal_unjudged(&backend_diagnosis, wp_goals);
        if anomaly_left_goals_unjudged {
            let field = |name: &str| {
                backend_diagnosis
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| json!(null))
            };
            gaps.push(json!({
                "code": incomplete_code::WP_BACKEND_ANOMALY,
                "reason": field("reason"),
                "kind": field("kind"),
                "model": field("model"),
                "anomaly_count": field("anomaly_count"),
            }));
        }

        // The goals were fetched after run_wp returned, and run_wp drops
        // main_wp_lock when it does, so a concurrent reload or proof on the
        // same session can replace the table in that window. The run recorded
        // how many goals it produced, so a disagreement with what was read
        // back is that window having been used: a reload that cleared the
        // table would otherwise leave an empty goal list, which no other gate
        // treats as suspicious, and the verdict would come back proved on
        // evidence belonging to a different project.
        //
        // Only when prop did not narrow the run. retain_selected_goals trims
        // the run's own goals while the read-back is of the whole session
        // table, so the two legitimately differ there: measured on
        // prop-named-asserts.c, prop "-one" gives 4 against 7. A narrowed
        // check also carries CHECK_NARROWED_BY_PROP and can never be proved,
        // so the window cannot produce a false proof on that path anyway.
        // A function-scoped check reads back that function's selected goals,
        // whereas the run measurement is the complete WP invocation.  Those
        // are deliberately different counts, just as with -wp-prop.
        let function_scoped = input_wp
            .pointer("/effective_wp_config/functions")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|functions| !functions.is_empty());
        if wanted.wp && narrowed_by_prop.is_none() && !function_scoped {
            let measured = input_wp.pointer("/measurement/goals").and_then(serde_json::Value::as_u64);
            let read_back = wp_goals.as_array().map(|goals| goals.len() as u64);
            if let (Some(measured), Some(read_back)) = (measured, read_back) {
                if measured != read_back {
                    gaps.push(json!({
                        "code": incomplete_code::WP_GOALS_CHANGED_UNDER_CHECK,
                        "reason": format!(
                            "The proof run produced {measured} goals and {read_back} were read \
                             back, so the goal table changed between the two."
                        ),
                        "run_goals": measured,
                        "read_back_goals": read_back,
                    }));
                }
            }
        }

        gaps.extend(smoke_test_gaps(wanted.wp && requested_smoke, input_wp));

        // The prop half only when WP ran: prop is a WP property filter and
        // narrows nothing in a check that asked for EVA alone, so reporting it
        // there is a gap about work the call never wanted.
        let narrowed_by_prop = narrowed_by_prop.filter(|_| wanted.wp);
        gaps.extend(self.withheld_by_request_gaps(rte, narrowed_by_prop).await);
        // Fail closed when the stream the gates below read was not read to the
        // end. Four of the codes are derived from messages and from nothing
        // else, so an incomplete drain and a clean run produce the same empty
        // list; without this entry the difference is invisible and the verdict
        // reads proved. Same shape as AST_PARSE_DIAGNOSTICS_UNAVAILABLE uses
        // for the sibling evidence source, and adding it once covers every
        // present and future message-derived gate rather than each one having
        // to prove its own input was complete.
        if messages_truncated {
            gaps.push(json!({
                "code": incomplete_code::WP_MESSAGES_TRUNCATED,
                "reason": "The analyzer's message stream was not read to the end, so the gates \
                           derived from it cannot distinguish a clean run from an unread one.",
            }));
        }
        gaps.extend(wp_message_gaps(messages, model));
        gaps.extend(input_wp.get("rte_diagnostic_gap").cloned());

        // Not from the drain, though it took a measurement to learn that. WP
        // emits its memory-model hypotheses from the batch entry point, and the
        // server request that runs proofs never reaches that code, so the
        // socket carries nothing to classify. A fresh Frama-C with provers off
        // is the only source, and it is one process rather than one per goal.
        let memory_model = self.memory_model_probe(wanted, input_wp).await;
        gaps.extend(memory_model_hypothesis_gap(&memory_model));
        gaps.extend(memory_model_unchecked_gap(&memory_model, wanted));

        RunEvidenceGates {
            gaps,
            backend_diagnosis,
            memory_model,
            anomaly_left_goals_unjudged,
        }
    }

    /// The contract-mutant probe for check {mutants: true}. Extracts the
    /// function with its dependencies from the main instance, which is the
    /// printed, self-contained source the splice expects, and proves the
    /// contract against each stub in its own process.
    async fn contract_mutant_probe(&self, function: Option<&str>, wp_config: &serde_json::Value) -> serde_json::Value {
        let Some(function) = function else {
            return super::wpcli::mutants_not_run("mutants need check's function: the stubs replace one body");
        };
        let signature = {
            let state = self.state.read().await;
            state.resolve_function(function).map(|info| info.signature.clone())
        };
        let Some(signature) = signature else {
            return super::wpcli::mutants_not_run(format!("no function named {function:?} is loaded"));
        };
        let extracted = match self.require_client().await {
            Ok(client) => client
                .get("plugins.ast-utils.extractFunctionWithDeps", json!(function))
                .await
                .ok(),
            Err(_) => None,
        };
        let Some(source) = extracted.as_ref().and_then(|e| e["source"].as_str()) else {
            return super::wpcli::mutants_not_run("the function could not be extracted");
        };
        let options = self
            .main_frama_c_state
            .lock()
            .await
            .as_ref()
            .map(|state| printed_source_options(&state.project_options))
            .unwrap_or_default();
        super::wpcli::run_contract_mutants(super::wpcli::ContractMutants {
            frama_c_path: &self.frama_c_path,
            source,
            function,
            signature: &signature,
            project_options: &options,
            run: wp_config,
        })
        .await
    }

    /// What check learns about the program rather than about the proof run:
    /// SV-COMP harness encoding, thread creation, pinned properties, contract
    /// mutants, recursive logic assumptions and allocation clauses.
    ///
    /// One step because they share an input and a position. Each reads the
    /// program as the run left it, after every analysis, and the pins and the
    /// harness check both need the property table, which is fetched here once
    /// and only when one of them will read it.
    async fn program_facts(&self, input: ProgramFactInputs<'_>) -> ProgramFacts {
        let ProgramFactInputs {
            pins,
            mutants,
            function,
            wp_config,
            audit_allocation,
        } = input;
        let pins = pins.filter(|pins| !pins.is_empty());
        let (harness, threads) = {
            let state = self.state.read().await;
            let harness: Vec<(String, String, Vec<String>)> = SVCOMP_PROPERTY_FUNCTIONS
                .iter()
                .filter_map(|(name, _)| state.resolve_function(name))
                .map(|info| {
                    let formals = super::wpcli::signature_parts(&info.signature, &info.name)
                        .map(|(_, params)| params.into_iter().map(|(_, n)| n.to_string()).collect())
                        .unwrap_or_default();
                    (info.name.clone(), info.declaration.clone(), formals)
                })
                .collect();
            let threads: Vec<&'static str> = THREAD_CREATION_FUNCTIONS
                .iter()
                .copied()
                .filter(|name| state.resolve_function(name).is_some())
                .collect();
            (harness, threads)
        };
        let properties = if pins.is_some() || !harness.is_empty() {
            match self.require_client().await {
                Ok(client) => fetch_properties(&client).await.ok(),
                Err(_) => None,
            }
        } else {
            None
        };

        let mut gaps = Vec::new();
        // A harness read against a table that could not be fetched says
        // nothing: the gap is about a property the program states, and a
        // program this call could not read states nothing here.
        if let Some(properties) = properties.as_deref() {
            gaps.extend(reachability_property_gap(&harness_encoding(&harness, properties)));
        }
        gaps.extend(concurrent_program_gap(&threads));
        if let Some(pins) = pins {
            gaps.extend(self.pinned_gaps(pins, properties.as_deref().unwrap_or_default()).await);
        }
        let mutant_probe = if mutants {
            self.contract_mutant_probe(function, wp_config).await
        } else {
            serde_json::Value::Null
        };
        gaps.extend(contract_mutant_gaps(&mutant_probe));
        // Keep the recursive logic query before the allocation property reload.
        let assumed_definitions = self.assumed_definitions_payload().await;
        if audit_allocation {
            match self.allocation_clause_evidence(function).await {
                Ok(allocation) => gaps.extend(allocation),
                Err(error) => gaps.push(allocation_evidence_unavailable(error.to_string())),
            }
        }
        ProgramFacts {
            gaps,
            mutant_probe,
            assumed_definitions,
        }
    }

    /// Inspect the allocation clauses of the selected functions and direct
    /// callees. This evidence is needed when WP drops a clause silently.
    async fn allocation_clause_evidence(
        &self,
        function: Option<&str>,
    ) -> Result<Vec<serde_json::Value>, McpError> {
        let client = self.require_client().await?;
        let properties = reload_fetch(
            &client,
            "kernel.properties.reloadStatus",
            "kernel.properties.fetchStatus",
        ).await?;
        let gaps = allocation_clause_gaps(&properties, None);
        let Some(function) = function.filter(|_| !gaps.is_empty()) else {
            return Ok(gaps);
        };

        let context = client.get("plugins.ast-utils.getContractContext", json!(function))
            .await.map_err(McpError::from)?;
        let callees = context["callees"].as_array().ok_or_else(|| {
            McpError::internal_error("ast-utils did not return the selected function's callees", None)
        })?;
        let names = callees.iter().filter_map(|callee| callee["function"].as_str());
        let state = self.state.read().await;
        let names = std::iter::once(function).chain(names).collect::<Vec<_>>();
        let markers = names.iter()
            .filter_map(|name| state.resolve_function(name))
            .map(|info| info.declaration.as_str())
            .filter(|marker| !marker.is_empty())
            .collect::<Vec<_>>();
        let mut gaps = allocation_clause_gaps(&properties, Some(&markers));
        if context["callee_resolution_complete"] != true || markers.len() != names.len() {
            gaps.push(allocation_evidence_unavailable(
                "Some call targets lack a declaration in the selected scope and the program states allocation clauses.",
            ));
        }
        Ok(gaps)
    }

    /// PINNED_PROPERTY_* for check's pins, against the property table as it
    /// stands after the run. A table that could not be read arrives empty and
    /// reports every pin as missing, because a pin is a claim this call has to
    /// establish.
    async fn pinned_gaps(
        &self,
        pins: &[PinnedProperty],
        properties: &[serde_json::Value],
    ) -> Vec<serde_json::Value> {
        let (scopes, formals) = {
            let state = self.state.read().await;
            let scopes: std::collections::HashMap<String, String> = pins
                .iter()
                .filter_map(|pin| pin.function.as_ref())
                .filter_map(|name| {
                    state.resolve_function(name).map(|info| (name.clone(), info.declaration.clone()))
                })
                .collect();
            let formals: std::collections::HashMap<String, Vec<String>> = state
                .functions
                .values()
                .filter_map(|info| {
                    let (_, params) = super::wpcli::signature_parts(&info.signature, &info.name)?;
                    let names = params.into_iter().map(|(_, name)| name.to_string()).collect();
                    Some((info.declaration.clone(), names))
                })
                .collect();
            (scopes, formals)
        };
        pinned_property_gaps(pins, properties, &scopes, &formals)
    }

    /// The recursive logic definitions WP will assume, for check's
    /// assumed_definitions. See assumed_definitions for why this is reported
    /// rather than gated.
    async fn assumed_definitions_payload(&self) -> serde_json::Value {
        let answer = match self.require_client().await {
            Ok(client) => client
                .get("plugins.ast-utils.getRecursiveLogic", json!(null))
                .await
                .map_err(|error| error.to_string()),
            Err(error) => Err(error.to_string()),
        };
        assumed_definitions(answer.as_ref().map_err(Clone::clone))
    }

    /// What this run will prove: the target functions, the guards generated for
    /// them, and the markers startProofs is given.
    ///
    /// Its own step because the order inside it is load-bearing and stating it
    /// once beats restating it at the call site: the RTE guards are generated
    /// before the prop selection resolves, so a filter naming an rte assert
    /// sees a property that did not exist when the run began.
    async fn resolve_what_to_prove(
        &self,
        client: &FramaCClient,
        params: &RunWpParams,
        rte_enabled: bool,
    ) -> Result<WpProofTargets, McpError> {
        let targets = self
            .resolve_wp_targets(client, params.functions.as_deref())
            .await?;

        // Recipe proofs use WP's batch selection, which generates guards and
        // applies the native property filter during goal generation.
        if params.is_recipe() {
            let rte_guarded = targets.iter()
                .filter(|info| rte_enabled && info.defined)
                .map(|info| info.name.clone())
                .collect();
            return Ok(WpProofTargets { targets, rte_guarded, decl_markers: None, prop_selection: None });
        }

        let rte_guarded = self.generate_rte_guards(client, &targets).await?;

        // A named target gets its own marker; "everything" asks for everything,
        // so global obligations like lemmas are scheduled too.
        let named_markers = params.functions.as_ref().map(|_| {
            targets
                .iter()
                .map(|info| info.declaration.clone())
                .collect::<Vec<_>>()
        });

        // After the RTE guards exist, so a prop naming an rte assert sees it.
        let prop_selection = match params.prop.as_deref() {
            Some(prop) => Some(self.select_prop_markers(client, &targets, prop).await?),
            None => None,
        };
        let decl_markers = prop_selection.clone().or(named_markers);
        Ok(WpProofTargets {
            targets,
            rte_guarded,
            decl_markers,
            prop_selection,
        })
    }

    pub async fn check_payload(&self, params: CheckParams) -> Result<serde_json::Value, McpError> {
        let wanted = WantedAnalyses::from_want(params.want.as_deref());
        let requested_smoke = params.smoke == Some(true);

        // Read before the WP parameters below consume it.
        let narrowed_by_prop = params.prop.clone();

        // The guard goes on the server rather than on this stack frame. The
        // reload below records these paths as the session's loaded files, and
        // run_wp, run_e_acsl and the goal detail path all re-read that list
        // from disk long after check has returned, so removing the directory
        // here left the session pointing at a file that was gone. Parking it
        // keeps one alive per session and replaces it when the next inline
        // check loads a different one.
        let (files, temporary_source_dir) = match params.source {
            Some(source) => {
                let (files, dir, guard) = materialize_check_source(&source)?;
                *self.current_check_source_dir.lock().await = Some(guard);
                (Some(files), Some(dir))
            }
            None => (params.files, None),
        };
        let receipt_files = files.clone().unwrap_or_default();

        let rte = self
            .check_rte_setting(params.rte, params.verify_profile.as_deref())
            .await;

        let reload = match self
            .reload_project(Parameters(ReloadProjectParams {
                files,
                include_paths: params.include_paths,
                defines: params.defines,
                force_includes: params.force_includes,
                isystem_paths: params.isystem_paths,
                nostdinc: params.nostdinc,
                machdep: params.machdep,
                compilation_database: params.compilation_database,

                // check does not register profiles; it names one that a
                // reload_project already registered, so a caller cannot make
                // one up in the same breath as proving under it.
                verify_profiles: None,
                verify_profiles_source: None,
                verify_profile: params.verify_profile.clone(),

                // Resolved above, so a named profile cannot silently turn it
                // off.
                rte: Some(rte),
                rte_unsigned: params.rte_unsigned,
                rte_pointer: params.rte_pointer,
                builtin_models: params.builtin_models,

                // check's own detail governs goals and alarms; the function
                // list it embeds is never the point of the call, and at full
                // size it dominates the payload.
                detail: None,
            }))
            .await
        {
            Ok(result) => tool_result_json(result),
            Err(error) => {
                return Ok(self
                    .check_reload_failed_payload(
                        &error,

                        // The resolved value, not the caller's. A profile
                        // stating rte:false loads without RTE, and reporting
                        // the caller's None here left the gap unsaid.
                        Some(rte),
                        params.function.as_deref(),
                        wanted,
                        receipt_files,
                        temporary_source_dir,
                    )
                    .await);
            }
        };

        // Null rather than absent for an analysis that was not asked for, so
        // the field set does not change with the request. Which of the two
        // reasons a null carries is in incomplete[], not in the shape.
        let (eva, eva_alarms) = if wanted.eva {
            // Moved rather than cloned, and built here rather than up front:
            // the reload above consumed a disjoint set of fields, so what these
            // two steps read is still owned and readable.
            self.check_eva_step(
                RunEvaParams {
                    profile: params.profile,
                    precision: params.precision,
                    main_function: params.function.clone(),
                    slevel: params.slevel,
                    ilevel: params.ilevel,
                },
                params.function.as_deref(),
            )
            .await
        } else {
            (serde_json::Value::Null, serde_json::Value::Null)
        };

        let (wp, wp_goals) = if wanted.wp {
            self.check_wp_step(
                RunWpParams {
                    functions: params.function.clone().map(|function| vec![function]),
                    prover: params.prover,
                    provers: params.provers,
                    timeout: params.timeout,
                    par: params.par,
                    steps: params.steps,
                    model: params.model,
                    prop: params.prop,
                    smoke: None,
                    check_memory_model: None,
                    smoke_probe: requested_smoke,
                    cache: None,
                    cancel: None,
                    drain_timeout_seconds: None,
                    retry_unproved: params.retry_unproved,
                    verify_profile: params.verify_profile.clone(),
                    ..RunWpParams::default()
                },
                params.function.as_deref(),
                params.detail.unwrap_or_default().is_full(),
            )
            .await
        } else {
            (serde_json::Value::Null, serde_json::Value::Null)
        };

        // Drained here rather than inside `reload_project`, because the
        // messages worth reading are not emitted at load time. Loading a file
        // whose callee has no contract says nothing; it is EVA that then warns
        // it is generating a default assigns, and WP that warns about the
        // memory model. Both run above this line.
        //
        // Losing the client here means the drain never happened while there was
        // something to drain, so this reports truncated rather than letting an
        // empty array read as a clean run. The failed-reload path above is the
        // opposite case: nothing ran, so nothing was missed.
        let (mut messages, messages_truncated) = match self.require_client().await {
            Ok(client) => drain_messages(&client).await,
            Err(_) => (Vec::new(), true),
        };

        // Plus anything the isolated CLI route read off its own output. That
        // route never touches the socket, so the drain above is empty for it
        // and the four message-derived gates saw nothing: measured,
        // check{provers} on generated-callee-spec.c reported no
        // GENERATED_CALLEE_SPEC and on wp-unsound-encoding.c no
        // WP_UNSOUND_ENCODING, while the same files without provers reported
        // both. Merged rather than replaced, because a run can reach WP one way
        // and still have kernel messages on the socket from the load.
        if let Some(from_cli) = wp.get("messages").and_then(serde_json::Value::as_array) {
            messages.extend(from_cli.iter().cloned());
        }

        let mut incomplete = check_incomplete_items(

            // The value this call actually loaded under, which is the caller's
            // only when the caller gave one. A profile stating rte:false loads
            // without RTE, and passing the caller's None here reported no
            // RTE_DISABLED gap for a load that had RTE off.
            Some(rte),
            &reload,
            &eva,
            &eva_alarms,
            &wp,
            &wp_goals,
            wanted,
        );
        let audit_lemmas = !super::wpcli::is_isolated_wp_run(&wp);
        let wp_only_table = self
            .wp_only_assumption_audit(wanted, params.function.as_deref(), &wp_goals, audit_lemmas, &mut incomplete)
            .await?;

        let RunEvidenceGates {
            gaps,
            backend_diagnosis,
            memory_model,
            anomaly_left_goals_unjudged,
        } = self
            .run_evidence_gates(RunEvidenceInputs {
                wanted,
                requested_smoke,
                rte,
                narrowed_by_prop: narrowed_by_prop.as_deref(),
                messages: &messages,
                messages_truncated,
                wp: &wp,
                wp_goals: &wp_goals,
            })
            .await;
        incomplete.extend(gaps);

        let ProgramFacts {
            gaps,
            mutant_probe,
            assumed_definitions: assumed_logic,
        } = self
            .program_facts(ProgramFactInputs {
                pins: params.pinned.as_deref(),
                mutants: params.mutants == Some(true),
                function: params.function.as_deref(),
                wp_config: &wp["effective_wp_config"],
                audit_allocation: wanted.wp && !check_step_failed(&wp),
            })
            .await;
        incomplete.extend(gaps);

        let recommended_next_call = check_next_call(NextCallInputs {
            backend_diagnosis: &backend_diagnosis,
            anomaly_left_goals_unjudged,
            eva_alarms: &eva_alarms,
            wp: &wp,
            wp_goals: &wp_goals,
            incomplete: &incomplete,
            wanted,
            function: params.function.as_deref(),
        });
        let verdict = if incomplete.is_empty() {
            "proved"
        } else {
            "incomplete"
        };

        // Built before summarizing takes ownership of `eva_alarms`, which is
        // the kernel property table and the only place a goal digest can reach
        // a predicate.
        let receipt_properties = property_status_map(
            wp_only_table
                .as_ref()
                .unwrap_or(&eva_alarms)
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default(),
        );

        // Everything above this line reads the complete arrays, so summarizing
        // cannot change the verdict, incomplete[], or the recommended call.
        let goals = wp_goals.as_array().cloned().unwrap_or_default();
        let established = established_by_target(&wp_goals, &incomplete);
        let summarize = !params.detail.unwrap_or_default().is_full();
        let (reported_goals, reported_alarms) = reported_arrays(summarize, wp_goals, eva_alarms);

        // Taken from the run that produced the goals, never from the session's
        // current load: a null wp (not asked for, or failed) checked nothing.
        let rte_coverage = wp
            .get("rte_coverage")
            .cloned()
            .unwrap_or_else(|| crate::mcp::server::rte_coverage(false));
        let mut payload = json!({
            "schema": CHECK_SCHEMA,
            "verdict": verdict,
            "rte_coverage": rte_coverage,
            "incomplete_guidance": incomplete_guidance(&incomplete),
            "incomplete": incomplete,

            // Same key order as the reload-failure payload above and as the
            // table in docs/architecture.md, so the two build sites of one
            // field set can be read side by side.
            "detail": if summarize { "summary" } else { "full" },
            "reload": reload,
            "eva": eva,
            "eva_alarms": reported_alarms,
            "wp": wp,
            "wp_goals": reported_goals,
            "wp_backend_diagnosis": backend_diagnosis,

            // Provenance for the one answer in this payload that did not come
            // through the socket. Carries the command, the model and the exit
            // code when it ran, and the reason when it did not, so a reader can
            // tell "nothing was assumed" from "nobody could look".
            "memory_model_probe": memory_model,
            "contract_mutant_probe": mutant_probe,
            "assumed_definitions": assumed_logic,
            "established": established,
            "messages": messages,
            "messages_truncated": messages_truncated,
            "recommended_next_call": recommended_next_call,
            "temporary_source_dir": temporary_source_dir,
        });
        payload["proof_receipt"] = self
            .check_proof_receipt(CheckReceiptInputs {
                payload: &payload,
                receipt_files,
                eva: &eva,
                wp: &wp,
                goals: &goals,
                wanted_eva: wanted.eva,
                stable_scope: params.function.as_deref(),
                properties: &receipt_properties,
            })
            .await;
        if summarize {
            trim_check_payload_for_summary(&mut payload);
        }
        Ok(payload)
    }

    /// The receipt for one check, lifted out of check_payload.
    ///
    /// One caller, which this tree usually treats as a reason not to extract.
    /// The exception is the length ceiling: check_payload is the function the
    /// ceiling was last raised to fit, and it had grown back to exactly the new
    /// limit, so the next edit to it would have failed a gate over whatever
    /// that
    /// edit happened to be. Moving the ceiling a second time for the same
    /// function would make the rule follow the code rather than bound it.
    ///
    /// It is also the one block in check_payload with a boundary: everything
    /// above assembles the response, and this reads that finished response back
    /// to describe what produced it.
    async fn check_proof_receipt(&self, inputs: CheckReceiptInputs<'_>) -> serde_json::Value {
        let CheckReceiptInputs {
            payload,
            receipt_files,
            eva,
            wp,
            goals,
            wanted_eva,
            stable_scope,
            properties,
        } = inputs;
        let mut reported = json!({
            "verdict": payload["verdict"].clone(),
            "incomplete": incomplete_digest(&payload["incomplete"]),
            "wp_failure_kind": wp.get("failure_kind").cloned().unwrap_or_else(|| json!(null)),
        });
        let goals_status_source = if super::wpcli::is_isolated_wp_run(wp) {
            reported["wp_attempts"] = wp["wp_attempts"].clone();
            CHECK_ISOLATED_NO_GOALS
        } else {
            "check_wp_goals"
        };
        self.proof_receipt(None, ProofReceiptRequest {
            tool: "check",
            source_files: receipt_files,
            wp_config: wp
                .get("effective_wp_config")
                .cloned()
                .unwrap_or_else(|| serde_json::Value::Null),

            // Absent for two different reasons that the payload can tell apart
            // and a stored receipt cannot, so the reason is written in rather
            // than left to a null.
            eva_config: eva.get("effective_options").cloned().unwrap_or_else(|| {
                eva_config_absent(if wanted_eva {
                    "eva_did_not_complete"
                } else {
                    "not_requested"
                })
            }),
            goals,
            stable_scope,
            goals_status_source,
            reported,
            properties,

            // check never prints the AST itself. It reaches WP through run_wp,
            // which prints once for its memory-model probe and digests that
            // same text into its own receipt, and nothing between the two
            // mutates the AST. Reading the answer off the WP payload is what
            // keeps a check to one print instead of two, each of which ships
            // the whole AST over the socket under a sixty-second budget.
            //
            // None when the run produced no digest, which puts the print back
            // where it was: a nested receipt that could not digest is not a
            // reason for this one to give up.
            ast_source: None,
            ast_digest: wp
                .pointer("/proof_receipt/subject/ast_digest")
                .and_then(|value| value.as_str()),
        })
        .await
    }

    #[tool(
        description = "Check a C file or inline C source by reloading if needed, running RTE/EVA/WP, and returning alarms, goals, and the recommended next MCP call."
    )]
    async fn check(
        &self,
        Parameters(params): Parameters<CheckParams>,
    ) -> Result<CallToolResult, McpError> {
        if let Some(variants) = params.variants.clone().filter(|v| !v.is_empty()) {
            return Ok(json_result(self.check_variants(params, variants).await?));
        }
        Ok(json_result(self.check_payload(params).await?))
    }

    /// Run the same check over several configurations and report them together.
    ///
    /// Sequential on purpose: each variant reloads the one Frama-C instance,
    /// so running them concurrently would have them overwrite each other's AST.
    ///
    /// The digest comparison is the part that earns this tool. Two variants
    /// whose defines select the same code produce identical goal counts and
    /// identical verdicts, and read as coverage that was never there; the only
    /// signal that separates them is the normalised AST. Reported as
    /// `duplicate_ast` against the first variant with that digest and the same
    /// AST-relevant inputs.
    async fn check_variants(
        &self,
        base: CheckParams,
        variants: Vec<CheckVariant>,
    ) -> Result<serde_json::Value, McpError> {
        let mut results = Vec::new();

        // Keyed by digest, holding every AST-relevant input group seen with it.
        // This stops a model sweep reading as a mistake: the digest hashes the
        // printed source, which no WP option changes.
        let mut digests: DigestGroups = DigestGroups::new();

        let mut labels_seen: std::collections::HashSet<String> = std::collections::HashSet::new();

        for (index, variant) in variants.iter().enumerate() {
            // Disambiguated rather than rejected. Labels are how duplicate_ast
            // points at the variant it collided with, so two variants sharing
            // one make that pointer name nothing; suffixing the index keeps the
            // caller's chosen name readable and the reference exact.
            let mut label = variant
                .label
                .clone()
                .unwrap_or_else(|| format!("variant{index}"));

            // Looped, not suffixed once: a caller who passes "a" twice and also
            // passes "a#1" would otherwise get two variants called "a#1", and
            // duplicate_ast names a label, so it would point at whichever of
            // them landed first.
            label = claim_label(&mut labels_seen, label, index);

            // params starts as base, so Option::or is the override: the
            // variant's value when it set one, the base's otherwise. One
            // expression per field, rather than an if-block here and an or_else
            // in the report below, which is how the two came to disagree about
            // what "effective" meant.
            let mut params = base.clone();
            params.variants = None;
            params.defines = variant.defines.clone().or(params.defines);
            params.machdep = variant.machdep.clone().or(params.machdep);
            params.model = variant.model.clone().or(params.model);

            let requested_defines = params.defines.clone().unwrap_or_default();
            let requested_machdep = params.machdep.clone();

            let payload = self.check_payload(params).await?;
            let digest = payload
                .pointer("/proof_receipt/subject/ast_digest")
                .and_then(|value| value.as_str())
                .map(str::to_string);

            // What the load used, not what was asked: the reload fills absent
            // defines and machdep from verify_profile. A failed reload records
            // neither, and then the request is all there is, with no machine
            // digest because nothing was loaded.
            let (effective_defines, effective_machdep, effective_machdep_digest) =
                match payload.get("reload").filter(|reload| reload.get("defines").is_some()) {
                    Some(reload) => (
                        serde_json::from_value::<Vec<String>>(reload["defines"].clone())
                            .unwrap_or_default(),
                        reload["machdep"].as_str().map(str::to_string),
                        reload["machdep_digest"].as_str().map(str::to_string),
                    ),
                    None => (requested_defines, requested_machdep, None),
                };

            // What the caller varied that could have changed the code. model is
            // deliberately not in it.
            let ast_inputs = (effective_defines.clone(), effective_machdep.clone());

            let mut entry = json!({
                "label": label,
                "defines": effective_defines,
                "machdep": effective_machdep,
                "machdep_digest": effective_machdep_digest,
                "model": payload.pointer("/wp/effective_wp_config/model").cloned(),
                "verdict": payload.get("verdict").cloned().unwrap_or(serde_json::Value::Null),
                "incomplete": payload
                    .get("incomplete")
                    .and_then(|v| v.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|i| i.get("code").and_then(|c| c.as_str()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
                "ast_digest": digest,
                "wp_backend_diagnosis": payload
                    .get("wp_backend_diagnosis")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                "proof_receipt_sha256": payload
                    .pointer("/proof_receipt/sha256")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            });

            // Grouped by program rather than by printed AST, which does not
            // carry the machine model.
            let program = variant_program_key(&entry);
            let duplicate_of = program.as_ref().and_then(|key| {
                digests.get(key).and_then(|groups| {
                    (!groups.iter().any(|(_, seen_inputs)| seen_inputs == &ast_inputs))
                        .then(|| groups[0].0.clone())
                })
            });
            if let Some(key) = program {
                let groups = digests.entry(key).or_default();
                if !groups
                    .iter()
                    .any(|(_, seen_inputs)| seen_inputs == &ast_inputs)
                {
                    groups.push((label.clone(), ast_inputs));
                }
            }
            if let (Some(obj), Some(first)) = (entry.as_object_mut(), duplicate_of) {
                obj.insert("duplicate_ast".to_string(), json!(first));
            }
            results.push(entry);
        }

        Ok(check_variants_summary(results))
    }

    async fn eva_alarms_payload(
        &self,
        function: Option<&str>,
        alarm_kind: Option<&str>,
        status: Option<&str>,
    ) -> Result<serde_json::Value, McpError> {
        let client = self.require_client().await?;
        let properties = fetch_properties(&client).await?;

        // Property fields (verified via integration test):
        //   scope: declaration marker of the enclosing function (e.g. "#F24")
        //   kind: "ensures", "requires", "instance", "behavior", etc.
        //   status: "valid", "unknown", "invalid", etc.
        //   descr, predicate, source.file, source.line, alarm, alarm_descr

        // Resolve function name to declaration marker for scope filtering
        let scope_marker = match function {
            Some(func) => Some(self.resolve_function_or_refresh(func).await?.declaration),
            None => None,
        };

        // Scope and kind first, status second, so the status vocabulary this
        // run holds is read off the rows the filter is about to run over rather
        // than off the whole project.
        let in_scope: Vec<_> = properties
            .iter()
            .filter(|prop| {
                if let Some(ref marker) = scope_marker {
                    // A property with no function scope belongs to no function,
                    // and WP assumes it while discharging every goal, so a
                    // function filter must not hide one. Dropping lemmas is
                    // what let "check --function f" report proved on a file
                    // whose only lemma is \false. Exempting kind "lemma" alone
                    // then left the same hole for axioms: an "admit lemma" and
                    // an axiom are both kind "axiom", a global invariant is
                    // "global_invariant", and none of them carries a scope
                    // field at all.
                    match prop["scope"].as_str() {
                        Some(prop_scope) if prop_scope != marker => return false,
                        _ => {}
                    }
                }
                if let Some(kind) = alarm_kind {
                    let prop_kind = prop["kind"].as_str().unwrap_or_default();
                    if prop_kind != kind {
                        return false;
                    }
                }
                true
            })
            .collect();

        // The same filter the goals half runs, for the same reason: this is one
        // parameter shared by two wants, and an aggregate that means "not
        // valid" on one table and nothing at all on the other is worse than not
        // having it. Alarms used to compare exactly and case-sensitively, so
        // {want: ["alarms"], status: "unproved"} answered [] rather than the
        // undischarged alarms, which is the wrong half of a result to get
        // wrong.
        let filtered: Vec<_> = match status {
            Some(status) => {
                reject_unknown_status(status, &present_statuses(in_scope.iter().copied()))?;
                in_scope
                    .into_iter()
                    .filter(|prop| {
                        goal_status_matches(prop["status"].as_str().unwrap_or_default(), status)
                    })
                    .collect()
            }
            None => in_scope,
        };

        Ok(json!(filtered))
    }

    pub async fn property_context_payload(
        &self,
        property_marker: &str,
    ) -> Result<serde_json::Value, McpError> {
        self.reject_stale_marker(property_marker, "get_wp_goals", json!({"want": ["alarms"]}))
            .await?;
        let client = self.require_client().await?;
        let properties = fetch_properties(&client).await?;

        let property = properties
            .iter()
            .find(|property| value_marker(property) == Some(property_marker))
            .cloned()
            .ok_or_else(|| {
                McpError::invalid_params(
                    format!("property marker '{}' not found", property_marker),
                    None,
                )
            })?;
        let scope = property.get("scope").and_then(|value| value.as_str());

        let functions = reload_fetch(
            &client,
            "kernel.ast.reloadFunctions",
            "kernel.ast.fetchFunctions",
        )
        .await?;
        let owning_function = scope.and_then(|scope| {
            functions.iter().find_map(|function| {
                if function.get("decl").and_then(|value| value.as_str()) == Some(scope) {
                    Some(json!({
                        "name": function.get("name").cloned().unwrap_or_default(),
                        "function_marker": scope,
                        "variable_marker": function.get("key").cloned().unwrap_or_default(),
                        "signature": function.get("signature").cloned().unwrap_or_default(),
                        "source_location": function.get("sloc").cloned().unwrap_or_default(),
                    }))
                } else {
                    None
                }
            })
        });
        let stable_scope = owning_function
            .as_ref()
            .and_then(|function| function.get("name"))
            .and_then(|value| value.as_str())
            .map(str::to_string);

        let properties_by_marker = property_status_map(&properties);
        let mut goals =
            fetch_wp_goals(&client).await?;
        for goal in &mut goals {
            add_identity_fields(goal);
            enrich_goal_with_property_status(goal, &properties_by_marker);
        }
        let goals_by_marker = property_status_map(&goals);
        let wp_goals = goals
            .into_iter()
            .filter_map(|mut goal| {
                if !goal_covers_property(&goal, property_marker) {
                    return None;
                }
                finish_goal(&mut goal, &goals_by_marker, stable_scope.as_deref());
                Some(goal)
            })
            .collect::<Vec<_>>();

        let related_annotations = properties
            .iter()
            .filter(|candidate| {
                if candidate.get("scope").and_then(|value| value.as_str()) != scope
                    || value_marker(candidate) == Some(property_marker)
                {
                    return false;
                }
                let candidate_kinstr = candidate
                    .get("kinstr_marker")
                    .or_else(|| candidate.get("kinstr"));
                let property_kinstr = property
                    .get("kinstr_marker")
                    .or_else(|| property.get("kinstr"));
                let same_kinstr = candidate_kinstr.is_some()
                    && property_kinstr.is_some()
                    && candidate_kinstr == property_kinstr;
                let candidate_line = candidate
                    .get("source_location")
                    .or_else(|| candidate.get("source"))
                    .and_then(|source| source.get("line"));
                let property_line = property
                    .get("source_location")
                    .or_else(|| property.get("source"))
                    .and_then(|source| source.get("line"));
                let same_line = candidate_line.is_some()
                    && property_line.is_some()
                    && candidate_line == property_line;
                same_kinstr || same_line
            })
            .cloned()
            .collect::<Vec<_>>();
        let raw_status = json!(raw_status(&property).unwrap_or("unknown"));
        let normalized_status = property
            .get("normalized_status")
            .cloned()
            .unwrap_or_else(|| json!("unknown"));

        Ok(json!({
            "property_marker": property_marker,
            "owning_function": owning_function,
            "kinstr_marker": property.get("kinstr_marker").or_else(|| property.get("kinstr")).cloned(),
            "source_location": property.get("source_location").cloned(),
            "property_kind": property.get("kind").cloned(),
            "acsl_text": property.get("predicate").or_else(|| property.get("descr")).cloned(),
            "source_text": property.get("descr").cloned(),
            "eva_status": {
                "raw_status": raw_status,
                "normalized_status": normalized_status,
                "counts_as_progress": property.get("counts_as_progress").cloned().unwrap_or_else(|| json!(false)),
                "vacuous": property.get("vacuous").cloned().unwrap_or_else(|| json!(false)),
                "requires_hypotheses": property.get("requires_hypotheses").cloned().unwrap_or_else(|| json!(false)),
            },
            "property": property,
            "wp_goals": wp_goals,
            "related_annotations": related_annotations,
        }))
    }

    /// Add RTE obligations to the loaded AST, and name the targets generation
    /// ran over.
    ///
    /// The alternative was refusing the run and telling the caller to reload
    /// with `rte=true`, which respawns Frama-C and discards every annotation
    /// injected this session, destroying the work the advice was given for.
    ///
    /// Two measurements on 33.0 shape this. The request needs the same
    /// `printDeclaration` then PVDecl marker pairing that `start_wp_proofs`
    /// does. And a target with nothing to guard answers `OK` and changes
    /// nothing, so a name in the result does not mean obligations appeared for
    /// it. Only defined functions can carry any.
    async fn generate_rte_guards(
        &self,
        client: &FramaCClient,
        targets: &[crate::state::FunctionInfo],
    ) -> Result<Vec<String>, McpError> {
        let mut guarded = Vec::new();
        for target in targets.iter().filter(|info| info.defined) {
            client
                .get("kernel.ast.printDeclaration", json!(target.declaration))
                .await
                .map_err(McpError::from)?;
            client
                .exec(
                    "plugins.wp.generateRTEGuards",
                    json!(pvdecl_marker(&target.declaration)?),
                    Duration::from_secs(60),
                )
                .await
                .map_err(McpError::from)?;
            guarded.push(target.name.clone());
        }
        Ok(guarded)
    }

    /// Empty WP's queue and report what was scheduled when it went.
    ///
    /// The epoch is bumped before the request rather than after, so a run that
    /// reads it once its own drain returns cannot miss a cancel that landed
    /// while it was polling and report a partial goal list as a complete one.
    async fn cancel_wp_queue(&self) -> Result<CallToolResult, McpError> {
        let client = self.require_client().await?;
        self.wp_cancel_epoch
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        client
            .set("plugins.wp.cancelProofTasks", json!(null))
            .await
            .map_err(McpError::from)?;
        let tasks = client
            .get("plugins.wp.getScheduledTasks", json!(null))
            .await
            .map_err(McpError::from)?;
        Ok(json_result(json!({
            "cancelled": true,
            "scheduled_tasks": tasks,
            "note": "WP's queue was emptied. Goals already proved keep their verdicts; \
                     the rest are simply not scheduled any more.",
        })))
    }

    /// The functions one run_wp call proves.
    ///
    /// No names means every function in the project, and that list is
    /// refreshed rather than read from the cache: scheduling with no marker
    /// proves the whole program, so guarding only what the cache happens to
    /// hold would prove goals for functions whose RTE obligations were never
    /// generated.
    async fn resolve_wp_targets(
        &self,
        client: &FramaCClient,
        names: Option<&[String]>,
    ) -> Result<Vec<crate::state::FunctionInfo>, McpError> {
        let Some(names) = names else {
            let entries = reload_fetch(
                client,
                "kernel.ast.reloadFunctions",
                "kernel.ast.fetchFunctions",
            )
            .await?;
            self.state.write().await.update_functions(&entries);
            let state = self.state.read().await;

            // Sorted, because this list is the run's identity and a HashMap
            // does not have one. It becomes wp_config.functions in the receipt
            // and it is the order main_contract_shape_findings walks, so its
            // findings reach incomplete[] in whatever order the map iterated.
            // Both are hashed into proof_receipt.sha256. Measured on
            // tests/fixtures/test_comprehensive.c before this line was sorted:
            // three identical runs produced three different receipts, which is
            // the exact opposite of what a receipt is for, and it reproduced on
            // an unmodified build so it was never a symptom of the code above.
            //
            // Whole-project WP has no meaningful target order to preserve, so
            // alphabetical costs nothing. The explicit-names path below already
            // follows the caller's order and must keep doing so.
            let mut targets: Vec<crate::state::FunctionInfo> =
                state.functions.values().cloned().collect();
            targets.sort_by(|a, b| a.name.cmp(&b.name));
            return Ok(targets);
        };
        let mut infos = Vec::new();
        for name in names {
            infos.push(self.resolve_function_or_refresh(name).await?);
        }
        Ok(infos)
    }

    /// Remember the model this process just proved under, or turn an abort
    /// into an explanation.
    ///
    /// Frama-C answers a memory model it cannot switch to with
    /// Log.AbortFatal("wp") and nothing else, which reads as though the source
    /// broke rather than the call sequence. The explanation is only added when
    /// the model actually changed in this process, so a run that aborted for
    /// its own reasons is not handed a wrong cause.
    async fn record_model_or_explain_abort(
        &self,
        client: &FramaCClient,
        protocol_diagnostics: Result<Vec<serde_json::Value>, McpError>,
        requested_model: &str,
        changed_from: Option<String>,
    ) -> Result<Vec<serde_json::Value>, McpError> {
        Ok(match protocol_diagnostics {
            Ok(diagnostics) => {
                // Scheduling succeeded, so this process has now run WP under
                // this model and the next change is the one that may abort.
                if let Some(state) = self.main_frama_c_state.lock().await.as_mut() {
                    state.wp_model_used = Some(requested_model.to_string());
                }
                diagnostics
            }
            Err(mut error) => {
                // Rebuilt in place rather than wrapped: the original carries
                // failure_kind and the protocol trace, and re-formatting its
                // Display into a new message nests the whole payload inside a
                // string nobody can read.
                if let Some(previous) = changed_from.as_deref() {
                    let advice = format!(
                        "this Frama-C process had already run WP under memory model \
                         {previous:?} and Frama-C does not always accept a change to \
                         {requested_model:?}; call reload_project for a fresh process, then \
                         run_wp with the model you want"
                    );
                    append_to_error_message(&mut error, &advice);
                    if let Some(data) = error.data.as_mut().and_then(|d| d.as_object_mut()) {
                        data.insert("previous_wp_model".to_string(), json!(previous));
                        data.insert("requested_wp_model".to_string(), json!(requested_model));
                    }
                }

                // A run that ran out of time is still running: the EXEC gave up
                // waiting, Frama-C did not give up proving, and the queue stays
                // full. Every later request then waits behind it and fails on
                // its own unrelated budget, which is how one slow run turns
                // into a session where nothing works and nothing says why.
                //
                // The queue is emptied here rather than left to the caller. The
                // cancel parameter documents that only a client able to issue a
                // second call mid-run can reach it, which a sequential agent
                // cannot; after the timeout has returned, this IS that second
                // call, and it is the only moment such an agent gets.
                if wp_timed_out(&error) {
                    self.wp_cancel_epoch
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let cancelled = client
                        .set("plugins.wp.cancelProofTasks", json!(null))
                        .await
                        .is_ok();
                    append_to_error_message(
                        &mut error,
                        &format!(
                            "WP's queue was {}, so goals already proved keep their verdicts \
                             and the next call does not queue behind this one",
                            if cancelled {
                                "emptied"
                            } else {
                                "left running, the cancel did not land"
                            }
                        ),
                    );
                    if let Some(data) = error.data.as_mut().and_then(|d| d.as_object_mut()) {
                        data.insert("wp_queue_cancelled".to_string(), json!(cancelled));
                    }
                }
                return Err(error);
            }
        })
    }

    /// Fill a proof run's config from a registered profile.
    ///
    /// Provers arrive as a list and leave as one comma-separated prover string,
    /// because that is Frama-C's own "-wp-prover alt-ergo,z3" and it is not the
    /// same request as this tool's plural `provers`, which runs a separate CLI
    /// attempt per prover. Routing a profile through the plural would silently
    /// change which execution path a run took.
    async fn apply_verify_profile(
        &self,
        params: &mut RunWpParams,
    ) -> Result<Option<AppliedProfile>, McpError> {
        let Some(name) = params.verify_profile.clone() else {
            return Ok(None);
        };
        let profile = self.verify_profile_named(&name).await?;

        // functions is required alongside the proof settings. Without it there
        // is no set for the coverage check below to compare against, so a
        // sources-only profile would label whatever the caller happened to ask
        // for as that target's evidence, which is the claim the check exists to
        // refuse. A target is a set of functions proved a particular way; a
        // profile naming only sources describes a load, not a proof.
        if profile.model.is_none()
            || profile.provers.is_empty()
            || profile.timeout_seconds.is_none()
            || profile.functions.is_empty()
            || profile.rte.is_none()
            || profile.nostdinc.is_none()
        {
            return Err(McpError::invalid_params(
                format!(
                    "verify_profile \"{name}\" is missing functions, model, provers, timeout_seconds, rte, or nostdinc, so it cannot be proof evidence"
                ),
                None,
            ));
        }
        if params.model.is_some()
            || params.timeout.is_some()
            || params.prover.is_some()
            || params.provers.is_some()

            // prop belongs with them. A filtered run attempts the obligations
            // the filter selects and leaves the rest, so its goal count and its
            // summary agree with each other while describing a subset, and
            // nothing downstream can tell that from a whole run. Refused here
            // rather than after it, because the run is the expensive part and
            // the answer does not depend on it. proof_coverage names the same
            // thing after the fact as proved_under_a_goal_filter.
            || params.prop.is_some()

            // And so does retry_unproved, for the timeout's version of the same
            // argument. The retry re-proves at double the profile's timeout and
            // the flipped goals replace the reported set everywhere downstream,
            // including the receipt; the session timeout is restored before the
            // receipt is taken and the receipt reads the live config, so the
            // receipt would record the declared timeout while some goals were
            // discharged at twice it. That is the mislabelling this list exists
            // to prevent, arriving through a parameter that does not look like
            // a proof setting.
            || params.retry_unproved == Some(true)
        {
            return Err(McpError::invalid_params(
                format!(
                    "verify_profile \"{name}\" is proof evidence and cannot be combined with \
                     model, prover, provers, timeout, prop, or retry_unproved overrides. Drop \
                     verify_profile to deviate from its proof settings."
                ),
                None,
            ));
        }
        let state = self.main_frama_c_state.lock().await;
        let state = state.as_ref().ok_or_else(no_project_loaded_err)?;
        if !profile_matches_loaded_project(&profile, &state.files, &state.project_options) {
            return Err(McpError::invalid_params(
                format!(
                    "verify_profile \"{name}\" does not match the loaded project. Reload its sources and load settings before using it as proof evidence."
                ),
                None,
            ));
        }
        // Unconditional now: the gate above refuses a profile with no function
        // set, so there is always something to compare against here.
        {
            if let Some(functions) = &params.functions {
                if !profile_covers_exactly(functions, &profile.functions) {
                    return Err(McpError::invalid_params(
                        format!(
                            "verify_profile \"{name}\" is the target that proves {:?}. This \
                             call names {:?}, so its result would not be evidence about that \
                             target. Drop verify_profile and pass the model directly to prove \
                             a subset.",
                            profile.functions, functions
                        ),
                        None,
                    ));
                }
                // Left as the caller wrote them, qualifiers and all.
            } else {
                // The profile's order is the target's canonical proof identity.
                params.functions = Some(profile.functions.clone());
            }
        }
        params.model = profile.model.clone();
        params.timeout = profile.timeout_seconds;
        if !profile.provers.is_empty() {
            params.prover = Some(profile.provers.join(","));
        }
        Ok(Some(AppliedProfile {
            name: name.clone(),

            // Carried from the snapshot this function validated, not looked up
            // again after the run. reload_project replaces the registry before
            // it waits on main_wp_lock, so a concurrent call can swap the
            // profile mid-proof and the floor checked at the end would belong
            // to a target this run was never configured for.
            min_goals: profile.min_goals,
            echo: json!({
                "name": name,
                "model": profile.model,
                "provers": profile.provers,
                "timeout_seconds": profile.timeout_seconds,
                "rte": profile.rte,
                "nostdinc": profile.nostdinc,
                "isystem_paths": profile.isystem_paths,
                "min_goals": profile.min_goals,

                // Repeated because they did not happen. A profile can say what
                // Frama-C was invoked with; it cannot run a separate script
                // over the same sources, and a verdict that stayed silent about
                // them would read as the build's verdict rather than WP's.
                //
                // "declared" is load-bearing in the name. The list is whatever
                // the profile author wrote, so it can be stale or short, and an
                // old profile carrying none is indistinguishable from a target
                // that has none. It bounds this verdict downward and never
                // upward: reading an empty list as "nothing else is checked" is
                // the one conclusion it does not support.
                "declared_build_gates_not_run_here": profile.build_gates,
                "reproduce": profile.reproduce,
            }),
        }))
    }

    /// The isolated per-prover retry, when this call asked for one.
    ///
    /// The plural "provers" argument is what selects the isolated CLI retry
    /// path; a singular "prover" and the environment defaults configure the
    /// live instance instead. requested_provers already holds the trimmed and
    /// validated list whenever "provers" was given.
    ///
    /// Never a profiled run. apply_verify_profile refuses a plural "provers"
    /// beside a profile and never sets one itself, so profile_applied is None
    /// on every path that reaches here, and there is no profile key to graft
    /// onto this exit's response.
    ///
    /// Split out of run_wp because it is a whole alternative answer rather than
    /// a step in the one below it: nothing after it runs, and it takes the
    /// project lock for itself.
    async fn run_isolated_wp_retries_for_main(
        &self,
        params: &RunWpParams,
        provers: &[String],
    ) -> Result<CallToolResult, McpError> {
        let (files, project_options) = {
            let main_state = self.main_frama_c_state.lock().await;
            let state = main_state.as_ref().ok_or_else(no_project_loaded_err)?;
            (state.files.clone(), state.project_options.clone())
        };
        let functions = params.functions.clone().unwrap_or_default();
        self.run_isolated_wp_retries(IsolatedWpRetry {
            files,
            project_options,
            rte_enabled: true,
            functions: functions.clone(),
            reported_functions: functions,
            provers: provers.to_vec(),
            params,
            scope: "main",
        })
        .await
    }

    #[tool(
        description = "Run WP deductive verification. Bare function names target the main \
            Frama-C instance; sandbox-prefixed names like exp42:foo target that sandbox. \
            If functions is omitted, verifies all annotated functions on the main instance. \
            RTE obligations are generated in place when the project was not loaded with rte."
    )]
    async fn run_wp(
        &self,
        Parameters(mut params): Parameters<RunWpParams>,
    ) -> Result<CallToolResult, McpError> {
        if let Some(answer) = self.run_wp_answered_without_a_main_run(&params).await {
            return answer;
        }

        // A recipe run owns its whole lock sequence and every setting, so it
        // leaves before a profile is applied or a lock is taken.
        if params.run.is_some() {
            return self.run_recipe(params).await;
        }

        // After the cancel above, for the reason stated there: resolving a
        // profile can fail on a name, and a caller getting out of a run it
        // cannot finish should not be refused over the config of a run it is
        // abandoning. Before everything else, because a run under this server's
        // defaults is not evidence about a target that declares its own model,
        // and naming a profile is how those values arrive together rather than
        // one transcription at a time. Keep the project from changing between
        // profile validation and the profiled run. Unprofiled isolated retries
        // retain their old parallel path below.
        let profile_wp_guard = if params.verify_profile.is_some() {
            Some(self.main_wp_lock.lock().await)
        } else {
            None
        };
        let profile_applied = self.apply_verify_profile(&mut params).await?;

        // Check project lock for main instance WP
        self.refuse_run_wp_while_project_locked().await?;
        let requested_provers = effective_wp_provers(&params)?;
        refuse_memory_model_check_off_the_isolated_route(&params)?;

        // The guard stays here, where a reader of run_wp can see that this is a
        // whole alternative answer rather than a step.
        if let Some(provers) = requested_provers
            .as_ref()
            .filter(|_| params.provers.is_some())
        {
            return self.run_isolated_wp_retries_for_main(&params, provers).await;
        }

        // Held across the whole transaction below: config, target resolution,
        // scheduling, drain, and goal fetch all act on process-global WP state,
        // and the client mutex only covers one request at a time. Without this,
        // two concurrent runs overwrite each other's config mid-flight and each
        // reports the union of both runs' goals. cancel_wp_queue takes no lock,
        // so a run stuck in drain can still be cancelled.
        //
        // The memory-model probe is inside it too, and that is a cost paid
        // deliberately rather than an oversight. The probe prints this AST and
        // spawns a frama-c over the print, measured at 2.3 s on the two
        // function fixture and capped by EXTERNAL_COMMAND_BUDGET at 60 s, and
        // for all of that time reload_project and every other WP call queue
        // behind this one. Holding the lock is what makes the probe describe
        // the program the goals were proved against: released first, a
        // concurrent reload_project would swap the AST out from under the
        // print, and the probe would answer about a different program while
        // reporting it beside this run's goals. That failure is silent in the
        // worst direction, since a newly loaded project needing no separation
        // reads as a proof that assumed nothing.
        let _wp_op_guard = if profile_wp_guard.is_none() {
            Some(self.main_wp_lock.lock().await)
        } else {
            None
        };

        // Rechecked under the lock: verify_program_step can set the flag while
        // this call waits for a run ahead of it, and the check at the top of
        // the handler was read before that wait.
        self.refuse_run_wp_while_project_locked().await?;

        self.run_wp_locked(params, requested_provers, profile_applied)
            .await
    }

    /// The transaction of a main-instance run_wp, from the entry state to the
    /// response.
    ///
    /// Split from run_wp so a caller that already holds main_wp_lock can run the
    /// same proof without taking it again: the mutex is not reentrant, and
    /// run_wp resolves a profile and refuses the project lock before it gets
    /// here. The caller holds main_wp_lock for the whole call, which is what
    /// the comment above the lock in run_wp says the transaction needs.
    pub(super) async fn run_wp_locked(
        &self,
        params: RunWpParams,
        requested_provers: Option<Vec<String>>,
        profile_applied: Option<AppliedProfile>,
    ) -> Result<CallToolResult, McpError> {
        self.run_wp_value_locked(params, requested_provers, profile_applied)
            .await
            .map(json_result)
    }

    /// run_wp_locked's answer before it is wrapped for the wire, for a caller
    /// that adds to it. Wrapping first and parsing back would print the whole
    /// WP document, read it again and print it a third time to add one key.
    pub(super) async fn run_wp_value_locked(
        &self,
        params: RunWpParams,
        requested_provers: Option<Vec<String>>,
        profile_applied: Option<AppliedProfile>,
    ) -> Result<serde_json::Value, McpError> {
        // Recorded, not enforced. Frama-C aborts on SOME memory model changes
        // within one process and not others: Typed+cast to Typed+nocast is
        // routine and the suite depends on it, while Bytes to Typed+cast comes
        // back as Log.AbortFatal("wp") with nothing else to go on. Predicting
        // which is which would block calls that work, so this only remembers
        // what ran, and the error path below uses it to explain an abort that
        // has already happened.
        let WpRunSubject {
            requested_model,
            rte_enabled,
            source_files,
            project_options,
            changed_from,
        } = self.wp_run_subject(&params).await?;
        let client = self.require_client().await?;
        // The reset can discard EVA's results, so the session's record of them
        // is read back from Frama-C rather than kept. Under main_eva_lock,
        // because the two parameters are EVA's as much as WP's: a check's EVA
        // half holds that lock from configuring to reading its alarms, and a
        // reset landing inside that window would pair its settings with an
        // invalidated run. Taken after main_wp_lock, which is the documented
        // order, and released before WP proves anything.
        // Recipe proofs already hold the EVA lock and start from a fresh AST.
        if !params.is_recipe() {
            let _eva_op_guard = self.main_eva_lock.lock().await;
            if !reset_wp_entry_state(&client).await? {
                self.state.write().await.eva_completed = false;
            }
        }
        self.apply_wp_config(&client, &params, requested_provers.as_ref())
            .await?;

        let WpProofTargets {
            targets,
            rte_guarded,
            decl_markers,
            prop_selection,
        } = self.resolve_what_to_prove(&client, &params, rte_enabled).await?;

        // Read before scheduling, so a cancel landing any time from here on is
        // visible to the check after the drain.
        let cancel_epoch = self
            .wp_cancel_epoch
            .load(std::sync::atomic::Ordering::SeqCst);

        // Read before any proof is scheduled. A timeout-heavy run drives the
        // one-minute average toward saturation on its own, so a reading taken
        // at response assembly would withdraw confidence from the very timeouts
        // it was asked to explain. See host_load.
        let host_load = crate::mcp::server::wpclass::host_load();

        // Frama-C answers a model it cannot switch to with Log.AbortFatal("wp")
        // and no further detail, which reads as though the source broke rather
        // than the call sequence did. Only said when the model actually changed
        // in this process, so a run that aborted for its own reasons is not
        // handed a wrong explanation.
        let mut recipe_cfg_counts = None;
        let protocol_diagnostics = if params.is_recipe() {
            self.start_recipe_proofs(&client, &params, rte_enabled).await.map(|(diagnostics, counts)| {
                recipe_cfg_counts = counts;
                diagnostics
            })
        } else {
            start_wp_proofs(&client, decl_markers.as_deref()).await
        };
        let protocol_diagnostics = self
            .record_model_or_explain_abort(
                &client,
                protocol_diagnostics,
                &requested_model,
                changed_from,
            )
            .await?;

        let mut progress = WpProofProgress::drain(&client, &params, protocol_diagnostics, Some(cancel_epoch)).await?;

        let function_names = targets
            .iter()
            .map(|info| info.name.clone())
            .collect::<Vec<_>>();

        // The defined subset, for the memory-model probe alone. The reported
        // config keeps every target, because that is the scope the caller asked
        // for and a reader diffing two runs needs it whole; the probe cannot
        // take the same list, because -wp-fct on a declared-but-undefined name
        // is "no function 'f'" and a Frama-C that aborts before printing
        // anything. generate_rte_guards filters on the same flag and for the
        // same reason: only a defined function has obligations to carry.
        let probe_functions = targets
            .iter()
            .filter(|info| info.defined)
            .map(|info| info.name.clone())
            .collect::<Vec<_>>();
        let report_function = (function_names.len() == 1).then(|| function_names[0].as_str());
        let wp_goals = fetch_wp_goals(&client).await?;
        let (prop_selection, wp_goals) = match (params.prop.as_deref(), prop_selection) {
            (Some(prop), Some(before)) => {
                let (selection, goals) = self
                    .settle_prop_selection(&client, &targets, prop, before, wp_goals, &mut progress)
                    .await?;
                (Some(selection), goals)
            }
            (_, other) => (other, wp_goals),
        };
        progress.check_cancelled(self);

        // Everything downstream reads the retried goals, so a goal that flipped
        // is valid in the receipt and in the proofread report too, not only in
        // the retry's own summary.
        let (wp_goals, timeout_retry) = self
            .retry_timed_out_goals(
                &client,
                WpTimeoutRetry {
                    params: &params,
                    provers: requested_provers.as_ref(),
                    markers: prop_selection.as_deref().or(decl_markers.as_deref()),
                    scope: GoalScope {
                        functions: (params.functions.is_some() && !params.is_recipe())
                            .then_some(function_names.as_slice()),
                        properties: prop_selection.as_deref(),
                    },
                },
                wp_goals,
                &mut progress,
            )
            .await?;
        progress.check_cancelled(self);

        // The floor on obligations generated, checked here because this is
        // where the count first exists, against the floor captured before the
        // run. Ahead of the proofread report rather than after it: that report
        // costs a Frama-C round trip per target function and this path throws
        // it away, which is the argument the profile already makes for refusing
        // prop before the run instead of after.
        if let Some(applied) = profile_applied.as_ref() {
            if let Some(message) = goal_floor_shortfall(
                &applied.name,
                applied.min_goals,
                &wp_goals,
                &function_names,
            ) {
                return Err(McpError::invalid_params(message, None));
            }
        }

        let mut proofread_report =
            main_proofread_report(&client, &wp_goals, &function_names, report_function).await;
        proofread_drop_stale_retry_advice(&mut proofread_report, &timeout_retry);

        {
            let mut state = self.state.write().await;
            state.set_wp_completed();
        }

        let mut response = wp_run_response(crate::mcp::server::WpRunResponse {
            tasks: progress.tasks,
            params: &params,
            functions: function_names.clone(),
            scope: "main",

            // Guards generated here count as RTE being on for this run, which
            // is what `rte` in the config has always meant to a reader. True
            // even for a target that needed none: zero obligations is the
            // complete set for a function with no arithmetic.
            rte_enabled: rte_enabled || !rte_guarded.is_empty(),

            // The load's setting, not this run's wish. run_wp generates WP's
            // guards in place even for a load with rte: false, but the two
            // unsigned switches are kernel state that the load set, and EVA
            // reads them too: turning them on here would make one call's EVA
            // and WP disagree about which obligations exist. So the guards this
            // run adds carry unsigned obligations exactly when the load asked
            // for them, and frama_c_options says which it was.
            unsigned_rte: project_options.unsigned_rte(),
            pointer_rte: project_options.pointer_rte(),
            frama_c_protocol: progress.diagnostics,
            proofread_report: Some(proofread_report),
            goals: Some(wp_goals.as_slice()),
            host_load,
        });

        // "Guarded", not "generated": generation ran over these targets, which
        // is not a claim that obligations appeared for each. Kept separate from
        // `rte` because it says what a reload costs, guards added in place
        // being lost the moment the project reloads without `rte=true`.
        response["rte_guarded_in_place"] = json!(rte_guarded);
        response["timeout_retry"] = timeout_retry;

        // Before the receipt is built, which copies it into its reported
        // section: a recipe run's identity is part of what the hash covers.
        if let Some(identity) = &params.recipe_identity {
            response["recipe"] = identity.clone();
        }
        if let Some(counts) = recipe_cfg_counts {
            response["recipe_cfg_counts"] = counts;
        }

        // What WP assumed about the memory model, on the tool that produced the
        // proof rather than only on check. The rte value passed is wider than
        // the project's own flag on purpose: run_wp generates WP's guards in
        // place for a main-instance run, so a project loaded without rte still
        // proves them and a probe told otherwise would describe a smaller
        // program.
        //
        // Over the printed AST rather than over state.files. See
        // memory_model_probe_over_printed_ast for why the files on disk are the
        // wrong program to ask.
        self.attach_probe_and_receipt(ProbeAndReceipt {
            client: &client,
            response: &mut response,
            project_options: &project_options,
            rte: rte_enabled || !rte_guarded.is_empty(),
            probe_functions: &probe_functions,
            temp_dir_prefix: "frama-c-mcp-wp-probe-ast-",
            source_files,
            wp_goals: &wp_goals,
            report_function,
            smoke: smoke_requested(&params),
        })
        .await?;

        // Beside the goals rather than in the receipt: the receipt already
        // records the model this ran under, and what this adds is which target
        // that model was supposed to belong to, and the command that decides
        // for it. A caller reading only the goals should not have to remember
        // either. Written into the payload directly, because this is the only
        // exit a profile can reach: the sandbox scope refuses one outright and
        // the isolated retries cannot be asked for beside one. The value is a
        // Value one line up, so going through the CallToolResult envelope would
        // pretty-print the whole WP document, drop the string, and print it
        // again to add one key. json_result's own comment is about not copying
        // this tree once, so doing it twice for a key insert is the cost it
        // warns about.
        if let Some(profile) = profile_applied {
            if let Some(object) = response.as_object_mut() {
                object.insert("verify_profile".to_string(), profile.echo);
            }
        }
        Ok(response)
    }

    /// Prove the goals that timed out a second time, at double the timeout, so
    /// "not proved" and "not proved yet" stop looking alike.
    ///
    /// A goal that flips only needed longer, and an agent told the difference
    /// stops rewriting a contract that was correct. One retry, not a loop: the
    /// question is whether the timeout was the binding constraint, and doubling
    /// once answers it.
    ///
    /// The cache is forced off for the retry, and that is the whole trick. WP
    /// caches a timeout the same as any other verdict, so a retry that leaves
    /// the cache alone replays the timeout and reports the goal as still
    /// unproved without ever giving it the longer run. Measured on
    /// prover-timeout.c at a first pass of 4 seconds: inheriting the cache
    /// returned in 9.0 seconds with the timed-out goal reading from_cache, and
    /// forcing None returned in 17.0 seconds with every goal proved afresh,
    /// which is the 8 second retry actually happening.
    ///
    /// The cost is that the goals which already succeeded are proved again too.
    /// There is no way to ask WP for one goal: startProofs takes a declaration,
    /// and the property filter names ACSL clauses, which the goals worth
    /// retrying generally do not have. Hence the flag, and hence it defaulting
    /// off.
    ///
    /// The timeout is read from the session rather than from the parameters,
    /// which carry None whenever the caller did not name one, and is put back
    /// afterwards. Frama-C settings are process state on a long-lived session,
    /// so a doubled timeout left behind would silently govern every later run.
    /// Measured: a following run that names no timeout takes the first pass's
    /// 4 seconds, not the retry's 8.
    async fn retry_timed_out_goals(
        &self,
        client: &FramaCClient,
        retry: WpTimeoutRetry<'_>,
        mut goals: Vec<serde_json::Value>,
        progress: &mut WpProofProgress,
    ) -> Result<(Vec<serde_json::Value>, serde_json::Value), McpError> {
        // Every exit below returns goals this narrowed, including the retried
        // set: prove_and_fetch re-reads the whole goal table rather than the
        // list handed in, so a prop run with retry_unproved reported the goals
        // of the properties prop excluded.
        let WpTimeoutRetry { params, provers, markers, scope } = retry;
        let narrow = |goals: &mut Vec<serde_json::Value>| scope.trim(goals);
        narrow(&mut goals);
        if params.retry_unproved != Some(true) {
            return Ok((goals, serde_json::Value::Null));
        }
        if !progress.drained() {
            return Ok((goals, json!({"attempted": false, "reason": "the proof run did not complete"})));
        }
        let timed_out: BTreeSet<String> = goals
            .iter()
            .filter(|goal| wp_goal_status_is(goal, "timeout"))
            .filter_map(|goal| wp_goal_identity(goal).map(str::to_string))
            .collect();
        if timed_out.is_empty() {
            return Ok((
                goals,
                json!({"attempted": false, "reason": "no goal timed out"}),
            ));
        }

        let before = client
            .get("plugins.wp.getTimeout", json!(null))
            .await
            .map_err(McpError::from)?
            .as_u64()
            .unwrap_or(0) as u32;

        // Zero is Frama-C's "no timeout at all", and it is also what a reply
        // this code cannot read as a number comes back as. Doubling either one
        // gives a retry with no bound, which is a hang rather than an answer,
        // so say what happened instead of running it.
        if before == 0 {
            return Ok((
                goals,
                json!({
                    "attempted": false,
                    "reason": "the session prover timeout is unset or unbounded, so there is nothing to double",
                }),
            ));
        }
        let doubled = before.saturating_mul(2);
        let retry_params = RunWpParams {
            timeout: Some(doubled),
            cache: Some("None".to_string()),
            ..params.clone()
        };
        let retried = match self.apply_wp_config(client, &retry_params, provers).await {
            Ok(()) => progress.prove_and_fetch(client, markers).await,
            Err(error) => Err(error),
        };

        // Restored before the retry's own failure is raised, so a retry that
        // errors does not leave the doubled timeout governing the session. The
        // retry's error wins if both fail: it is the one that says what went
        // wrong, and a restore failing on top of it is the same broken
        // connection reported twice.
        let restored = client
            .set("plugins.wp.setTimeout", json!(before))
            .await
            .map_err(McpError::from);
        let mut retried = retried?;
        restored?;
        narrow(&mut retried);

        let report = timeout_retry_report(&timed_out, &retried, before, doubled);
        Ok((retried, report))
    }

    /// The property markers a prop filter selects among the targets'
    /// properties.
    ///
    /// prop narrows what is proved, not only what is configured. It used to
    /// reach WP's -wp-prop setting alone, which the socket's startProofs never
    /// reads for a declaration, so every goal of the function was generated
    /// and reported whatever prop said. run_wp proves and retries the markers
    /// returned here in place of the functions' declarations.
    ///
    /// WP's -wp-prop syntax, as far as this server can honour it exactly: a
    /// comma-separated list of property names or "@kind" categories, each
    /// optionally prefixed with "+" (select) or "-" (exclude). With no positive
    /// entry every property of the targets is selected before the exclusions.
    /// A name matches a property carrying that label; "@kind" matches the
    /// property's kind, or its suffix, so "@invariant" matches loop_invariant.
    /// A selection that matches nothing is refused with what was available,
    /// because proving nothing and reporting it as the run is the silent
    /// answer this replaces.
    pub(super) async fn select_prop_markers(
        &self,
        client: &FramaCClient,
        targets: &[crate::state::FunctionInfo],
        prop: &str,
    ) -> Result<Vec<String>, McpError> {
        for target in targets.iter().filter(|info| info.defined) {
            client
                .get("kernel.ast.printDeclaration", json!(target.declaration))
                .await
                .map_err(McpError::from)?;
        }
        let scopes: BTreeSet<&str> = targets.iter().map(|info| info.declaration.as_str()).collect();
        let properties = fetch_properties(client).await?;

        // Global assumptions have no scope. WP applies them to every target, so
        // they must remain selectable alongside properties owned by one of the
        // target declarations.
        let in_scope: Vec<&serde_json::Value> = properties
            .iter()
            .filter(|row| {
                row["scope"]
                    .as_str()
                    .is_none_or(|scope| scopes.contains(scope))
            })
            .collect();
        let selected = select_prop_rows(&in_scope, prop);
        if selected.is_empty() {
            let mut available: BTreeSet<String> = BTreeSet::new();
            for row in &in_scope {
                if let Some(kind) = row["kind"].as_str() {
                    available.insert(format!("@{kind}"));
                }
                for name in row["names"].as_array().into_iter().flatten().filter_map(|n| n.as_str()) {
                    available.insert(name.to_string());
                }
            }
            return Err(McpError::invalid_params(
                format!("prop {prop:?} selects no property of the target functions; available: {available:?}"),
                None,
            ));
        }
        Ok(selected)
    }

    /// The selection again, over the properties that exist once the proofs ran,
    /// and the proofs of the ones that gained no goal.
    ///
    /// Call-site preconditions and exit conditions are registered by Frama-C
    /// while WP generates their goals, so the selection read before scheduling
    /// cannot name them. Two things followed. A goal WP generated anyway was
    /// trimmed out of a fresh session's result, because its property was not in
    /// the selection. And a property that nothing generated a goal for was never
    /// scheduled, because only the selected markers are handed to startProofs;
    /// a session that had already run unfiltered found both registered and
    /// reported both. So the selection is read again, a marker that has no goal
    /// yet is scheduled, and that repeats while new properties keep appearing,
    /// to a small bound. The earlier selection stays in the answer: widening
    /// must not lose a property that was selected.
    pub(super) async fn settle_prop_selection(
        &self,
        client: &FramaCClient,
        targets: &[crate::state::FunctionInfo],
        prop: &str,
        before: Vec<String>,
        mut goals: Vec<serde_json::Value>,
        progress: &mut WpProofProgress,
    ) -> Result<(Vec<String>, Vec<serde_json::Value>), McpError> {
        const ROUNDS: usize = 3;
        let scopes: BTreeSet<&str> = targets.iter().map(|info| info.declaration.as_str()).collect();
        let mut selection = before;
        let mut selected_instances = BTreeSet::new();
        for round in 0..=ROUNDS {
            progress.check_cancelled(self);
            if !progress.drained() {
                break;
            }
            let properties = fetch_properties(client).await?;
            let in_scope: Vec<&serde_json::Value> = properties
                .iter()
                .filter(|row| row["scope"].as_str().is_none_or(|scope| scopes.contains(scope)))
                .collect();
            let mut pending = Vec::new();
            let selected = select_prop_rows(&in_scope, prop);
            selected_instances.extend(in_scope.iter().filter_map(|row| {
                let key = row["key"].as_str()?;
                (row["kind"] == "instance" && selected.iter().any(|p| p == key)).then(|| key.to_string())
            }));
            for key in selected {
                if selection.contains(&key) {
                    continue;
                }
                let has_goal = goals.iter().any(|goal| goal["property"].as_str() == Some(key.as_str()));
                selection.push(key.clone());
                if !has_goal {
                    pending.push(key);
                }
            }
            if pending.is_empty() {
                break;
            }
            progress.check_cancelled(self);
            if !progress.drained() {
                break;
            }
            if round == ROUNDS {
                progress.tasks["drained"] = json!(false);
                progress.tasks["property_selection_incomplete"] = json!(true);
                break;
            }
            goals = progress.prove_and_fetch(client, Some(&pending)).await?;
        }
        // WP may accept a call-instance marker and emit no VC. Keep the
        // scheduler status separate from whether those properties were tried.
        let unresolved: Vec<_> = selected_instances.into_iter()
            .filter(|key| !goals.iter().any(|goal| goal["property"].as_str() == Some(key.as_str())))
            .collect();
        if !unresolved.is_empty() && progress.drained() {
            progress.tasks["property_selection_incomplete"] = json!(true);
            progress.tasks["unresolved_properties"] = json!(unresolved);
        }
        Ok((selection, goals))
    }

    async fn verification_counts_payload(&self) -> Result<serde_json::Value, McpError> {
        let client = self.require_client().await?;
        let properties = reload_fetch(
            &client,
            "kernel.properties.reloadStatus",
            "kernel.properties.fetchStatus",
        )
        .await?;

        let (project_loaded, eva_state, wp_state) = {
            let state = self.state.read().await;
            (
                state.project_loaded,
                state.eva_completed,
                state.wp_completed,
            )
        };

        let mut by_status: HashMap<String, u64> = HashMap::new();
        let mut by_normalized_status: HashMap<String, u64> = HashMap::new();
        let mut by_kind: HashMap<String, u64> = HashMap::new();
        let mut non_progress_count = 0u64;
        let mut vacuous_count = 0u64;
        for prop in &properties {
            let status = prop["status"].as_str().unwrap_or("unknown");
            *by_status.entry(status.to_string()).or_default() += 1;

            // Through the shared helpers, not by reading the enriched fields
            // directly. A row from kernel.properties.fetchStatus carries only
            // `status`: reading `normalized_status` bare filed every property
            // under "unknown" and every one as non-progress, so a caller who
            // looked here saw nothing proved while by_status showed most of it
            // valid. Only the test fixtures ever carried the enriched fields,
            // which is why the two counts agreed in the suite and nowhere else.
            let normalized = property_normalized_status(prop);
            let normalized = if normalized.is_empty() {
                "unknown"
            } else {
                normalized
            };
            *by_normalized_status
                .entry(normalized.to_string())
                .or_default() += 1;
            if !check_goal_counts_as_progress(prop) {
                non_progress_count += 1;
            }
            if prop["vacuous"].as_bool().unwrap_or(false) {
                vacuous_count += 1;
            }
            let kind = prop["kind"].as_str().unwrap_or("unknown");
            *by_kind.entry(kind.to_string()).or_default() += 1;
        }

        let mut result = json!({
            "total_properties": properties.len(),
            "by_status": by_status,
            "by_normalized_status": by_normalized_status,
            "by_kind": by_kind,
            "non_progress_count": non_progress_count,
            "vacuous_count": vacuous_count,
        });

        if eva_state {
            let client = self.require_client().await?;
            let comp = get_eva_computation_state(&client)
                .await
                .unwrap_or(json!(null));
            result["eva"] = comp;
        }
        if wp_state {
            // Read the scheduler, do not wait on it. This is a status query,
            // and reporting WP as busy is the honest answer when it is; the
            // draining wait belongs to `run_wp`, which is claiming a result.
            let client = self.require_client().await?;
            let tasks = client
                .get("plugins.wp.getScheduledTasks", json!(null))
                .await
                .unwrap_or(json!(null));
            result["wp"] = tasks;
        }

        result["session"] = json!({
            "project_loaded": project_loaded,
            "eva_completed": eva_state,
            "wp_completed": wp_state,
        });

        // The property table itself is deliberately absent. `counts` is the
        // want a caller picks to avoid the table, and shipping it anyway made
        // the cheapest question the second most expensive answer: 37 full rows
        // for a 6-line summary on a 4-function file. `goals` and `alarms`
        // return rows, and both filter.
        Ok(result)
    }

    #[tool(
        description = "Read what the analyses concluded, from the one property table they all share. want can include goals (the default: WP proof goals, filtered by function and status, or diffed against an earlier run with since), alarms (EVA alarms, filtered by function, alarm_kind, or status), counts (property counts by category plus EVA and WP state), vc (the verification condition for one function, as a sequent, needs function), and investigation (one property joined to its value ranges, its callers, and the annotations on its function, needs marker and takes depth). A lone want answers bare; several answer under their own names."
    )]
    async fn get_wp_goals(
        &self,
        Parameters(params): Parameters<GetWpGoalsParams>,
    ) -> Result<CallToolResult, McpError> {
        let want = params.want.unwrap_or_else(|| vec![FindingKind::Goals]);
        if want.is_empty() {
            return Err(McpError::invalid_params("want must not be empty", None));
        }
        let single = want.len() == 1;

        // A parameter passed without a want that reads it gets an answer that
        // ignored it, so each is rejected against the want set rather than in
        // the branch that would have used it. The schema is flat and cannot say
        // this, which leaves the error message as the only place it is stated;
        // context makes the same rule the same way.
        if params.alarm_kind.is_some() && !want.contains(&FindingKind::Alarms) {
            return Err(McpError::invalid_params(
                "alarm_kind needs want to contain \"alarms\"",
                None,
            ));
        }
        let investigation_params =
            params.marker.is_some() || params.depth.is_some() || params.callstack.is_some();
        if investigation_params && !want.contains(&FindingKind::Investigation) {
            return Err(McpError::invalid_params(
                "marker, depth, and callstack need want to contain \"investigation\"",
                None,
            ));
        }
        if params.since.is_some() && !want.contains(&FindingKind::Goals) {
            return Err(McpError::invalid_params(
                "since needs want to contain \"goals\"",
                None,
            ));
        }
        let vc_params = params.include_wp_print.is_some()
            || params.include_why3_dump.is_some()
            || params.include_counter_examples.is_some();
        if vc_params && !want.contains(&FindingKind::Vc) {
            return Err(McpError::invalid_params(
                "include_wp_print, include_why3_dump, and include_counter_examples need want to contain \"vc\"",
                None,
            ));
        }

        // The one parameter two wants read, so it takes either rather than a
        // particular one. A VC is a single function's sequent and filters
        // nothing, but refusing {want: ["alarms", "vc"], status} would reject a
        // request the alarms half consumes.
        if params.status.is_some()
            && !want.contains(&FindingKind::Goals)
            && !want.contains(&FindingKind::Alarms)
        {
            return Err(McpError::invalid_params(
                "status needs want to contain \"goals\" or \"alarms\"",
                None,
            ));
        }

        let mut result = serde_json::Map::new();
        for kind in want {
            let value = match kind {
                FindingKind::Goals => {
                    self.wp_goals_payload(
                        params.function.as_deref(),
                        params.status.as_deref(),
                        params.since.as_deref(),
                    )
                    .await?
                }
                FindingKind::Alarms => {
                    self.eva_alarms_payload(
                        params.function.as_deref(),
                        params.alarm_kind.as_deref(),
                        params.status.as_deref(),
                    )
                    .await?
                }
                FindingKind::Counts => self.verification_counts_payload().await?,
                FindingKind::Vc => {
                    let function = params.function.as_deref().ok_or_else(|| {
                        McpError::invalid_params("function is required for vc", None)
                    })?;
                    self.wp_goal_details_payload(
                        function,
                        params.include_wp_print.unwrap_or(false),
                        params.include_why3_dump.unwrap_or(false),
                        params.include_counter_examples.unwrap_or(false),
                    )
                    .await?
                }
                FindingKind::Investigation => {
                    let marker = params.marker.as_deref().ok_or_else(|| {
                        McpError::invalid_params("marker is required for investigation", None)
                    })?;
                    self.investigation_payload(marker, params.depth.as_deref(), params.callstack)
                        .await?
                }
            };
            if single {
                return Ok(json_result(value));
            }
            result.insert(kind.name().to_string(), value);
        }
        Ok(json_result(serde_json::Value::Object(result)))
    }

    /// The WP goal list, which is what this tool answered before it took a
    /// want.
    async fn wp_goals_payload(
        &self,
        function: Option<&str>,
        status: Option<&str>,
        since: Option<&str>,
    ) -> Result<serde_json::Value, McpError> {
        // Paired here rather than checked as two separate conditions, so the
        // diff below can take a plain scope: a "since" that reached it always
        // has one. The scope kept is the caller's own spelling, sandbox prefix
        // and all, because run_wp records that same spelling under
        // wp_config.functions and the two are compared as written. Handing the
        // diff stable_scope instead compared a bare "foo" against the "exp:foo"
        // the receipt holds, which rejected every sandbox diff.
        let diff_since = match (since, function, status) {
            (Some(_), _, Some(_)) => {
                return Err(McpError::invalid_params(
                    "status cannot be combined with since; a diff already reports every status transition",
                    None,
                ))
            }
            (Some(_), None, _) => {
                return Err(McpError::invalid_params(
                    "function is required with since so both runs have the same scope",
                    None,
                ))
            }
            (Some(since), Some(function), None) => {
                self.refuse_unusable_since(since, function).await?;
                Some(since)
            }
            (None, _, _) => None,
        };
        let client: Arc<FramaCClient>;
        let scope_marker: Option<String>;
        let stable_scope: Option<String>;

        // A colon marks a sandbox name, "experiment_id:function", which lives
        // in its own Frama-C process and so needs its scope resolved there.
        if let Some(sandbox) = function.filter(|name| name.contains(':')) {
            let resolved = self.resolve_client(sandbox).await?;
            client = resolved.client.clone();
            stable_scope = Some(resolved.function.clone());
            let funcs = reload_fetch(
                &client,
                "kernel.ast.reloadFunctions",
                "kernel.ast.fetchFunctions",
            )
            .await?;
            scope_marker = funcs.iter().find_map(|f| {
                let name = f.get("name").and_then(|v| v.as_str());
                let decl = f.get("decl").and_then(|v| v.as_str());
                if name == Some(resolved.function.as_str()) {
                    decl.map(str::to_string)
                } else {
                    None
                }
            });
        } else {
            client = self.require_client().await?;
            stable_scope = function.map(str::to_string);
            scope_marker = match function {
                Some(func) => Some(self.resolve_function_or_refresh(func).await?.declaration),
                None => None,
            };
        }

        let mut properties = fetch_properties(&client).await?;

        // Goals inherit authorship from the clause they discharge, so mark the
        // properties and let enrichment carry the field across. Scoped calls
        // only: getClauseOrigin answers per function, so a whole-project list
        // would need one request per function, and reports nothing instead.
        // Both or neither: without a scope marker there is no way to tell this
        // function's rows from the rest of the project's, and marking them all
        // is how they get stamped with someone else's authorship.
        if let (Some(name), Some(scope)) = (stable_scope.as_deref(), scope_marker.as_deref()) {
            self.mark_clause_origin(&client, name, Some(scope), &mut properties)
                .await;
        }
        let properties_by_marker = property_status_map(&properties);

        let mut goals =
            fetch_wp_goals(&client).await?;
        for goal in &mut goals {
            add_identity_fields(goal);
        }
        let goals_by_marker = property_status_map(&goals);

        // A status this data cannot hold is a typo, and answering it with an
        // empty list reads exactly like "everything is proved". run_wp reported
        // five timeouts and {status: "unproved"} here answered [], which is the
        // wrong half of a proof result to get wrong.
        if let Some(status) = status {
            let scoped = goals.iter().filter(|g| {
                scope_marker
                    .as_ref()
                    .is_none_or(|marker| g["scope"].as_str() == Some(marker.as_str()))
            });
            reject_unknown_status(status, &present_statuses(scoped))?;
        }

        // Filtered before either mode reads it, so the diff below compares the
        // same set list mode would return. Filtering only the augmented copy
        // would diff a scoped current side against an unscoped stored one, and
        // report every other function's goals as disappeared.
        let selected: Vec<serde_json::Value> = goals
            .iter()
            .filter(|g| {
                if let Some(ref marker) = scope_marker {
                    if g["scope"].as_str() != Some(marker.as_str()) {
                        return false;
                    }
                }
                if let Some(status) = status {
                    let goal_status = g["status"].as_str().unwrap_or_default();
                    if !goal_status_matches(goal_status, status) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        if let Some(since) = diff_since {
            // `stable_goal_id` is a digest over the goal's fields, so it only
            // agrees within one code path: list mode enriches a goal with
            // property status and dependencies before computing the id and the
            // receipt path does not. Building the current side with
            // `proof_receipt_goals`, the same function that built the stored
            // side, is what keeps the join from reporting every goal as
            // disappeared and reappeared.
            let current =
                proof_receipt_goals(&selected, stable_scope.as_deref(), &properties_by_marker);

            // Retaken rather than held across the fetches above, which are
            // Frama-C round trips: a read guard spanning those blocks every
            // writer for the length of a WP run. refuse_unusable_since already
            // answered both refusals this receipt can earn, so the lookup here
            // is the same one it made, not a second kind of it.
            let state = self.state.read().await;
            let previous = state
                .receipt_goals(since)
                .ok_or_else(|| unknown_since_error(since))?;
            return Ok(proof_goal_diff(since, previous, &current));
        }

        // Add `goal_kind` and (if any) `hash_label` to each goal, so callers
        // can distinguish spec, source assert, and RTE failures.
        let mut advice_carried: BTreeSet<String> = BTreeSet::new();
        let augmented: Vec<serde_json::Value> = selected
            .into_iter()
            .map(|mut g| {
                add_identity_fields(&mut g);
                enrich_goal_with_property_status(&mut g, &properties_by_marker);
                finish_goal(&mut g, &goals_by_marker, stable_scope.as_deref());

                // The goal keeps what is its own. The advice, which is a
                // function of category and goal kind rather than of the goal,
                // rides on the first goal of each pair and the rest name it by
                // key. Attaching the whole classification per goal is what made
                // a legitimately-stuck function unreadable: 21 goals, 147 KB,
                // of which the duplicated advice was 106 KB, against 1.7 KB of
                // triage fields and two distinct categories underneath.
                //
                // An earlier attempt capped how many goals carried the block,
                // which still duplicated up to the cap and dropped advice past
                // it. A second appended the advice as one extra array element,
                // which is worse: every element of this array is a goal, and
                // three stdio tests walk it expecting that. Carrying it on a
                // real goal keeps the contract and still emits each advice
                // once.
                //
                // The carrier is the first classified goal of its key, in the
                // order this array is about to be emitted in. That is what
                // makes the key resolvable in a truncated view, and it is the
                // whole reason the election is positional: check summarizes
                // this array with summarize_entries, which keeps the first few
                // entries passing goal_needs_failure_classification, the same
                // predicate that decides classification here. So the carrier of
                // a key is scanned before every other goal of that key and is
                // kept whenever any of them is. Electing by smallest
                // stable_goal_id instead, which an earlier version did, picks a
                // digest uncorrelated with position, and a shown goal's
                // advice_key then routinely named a carrier that truncation had
                // dropped, leaving that advice in no part of the reply.
                if goal_needs_failure_classification(&g) {
                    let classification = classify_wp_failure_from_goal(&g, function);
                    let (mut per_goal, key, advice) = split_goal_classification(&classification);

                    // insert answers whether this key has been seen, so first
                    // wins and nothing later can attach a second copy. Goals
                    // with no stable_goal_id need no special case any more: the
                    // carrier is a position rather than a name, so there is
                    // nothing for a later pass to fail to look up.
                    if advice_carried.insert(key) {
                        if let Some(obj) = per_goal.as_object_mut() {
                            obj.insert("advice".to_string(), advice);
                        }
                    }
                    if let Some(obj) = g.as_object_mut() {
                        obj.insert("failure_classification".to_string(), per_goal);
                    }
                }
                g
            })
            .collect();

        Ok(json!(augmented))
    }

    /// The refusals a "since" can earn before any Frama-C work is done.
    ///
    /// Both are answered by session state alone, so asking here rather than
    /// inside wp_goal_diff is the difference between telling a caller their
    /// receipt is unusable and telling them after a property fetch, a goal
    /// fetch and a clone of every goal, all of which the diff then discards.
    ///
    /// The scope compared is the caller's own spelling, sandbox prefix and all,
    /// because run_wp records that same spelling under wp_config.functions.
    /// Comparing the resolved bare name instead matched "foo" against the
    /// "exp:foo" a sandbox receipt holds and rejected every sandbox diff.
    async fn refuse_unusable_since(&self, since: &str, function: &str) -> Result<(), McpError> {
        let state = self.state.read().await;
        let Some(receipt) = state.receipt_body(since) else {
            return Err(unknown_since_error(since));
        };
        if receipt["goals_status_source"].as_str().is_some_and(isolated_receipt_has_no_goals) {
            return Err(McpError::invalid_params(
                "since receipt came from isolated WP and has no per-goal results",
                None,
            ));
        }
        let functions = receipt
            .pointer("/wp/functions")
            .and_then(|value| value.as_array());
        if functions
            .is_none_or(|functions| functions.len() != 1 || functions[0].as_str() != Some(function))
        {
            return Err(McpError::invalid_params(
                format!(
                    "since receipt was not scoped to function {function:?}; compare runs with the same scope"
                ),
                None,
            ));
        }
        Ok(())
    }

    pub async fn current_annotations_payload(
        &self,
        function: &str,
    ) -> Result<serde_json::Value, McpError> {
        // One match, not two calls to scope_for_function. Asking twice meant
        // the sandbox arm had to assert an experiment id the first call already
        // carried, and the main arm had to declare a sandbox unreachable
        // because the branch above had returned. Binding both arms here says
        // the same thing without either claim.
        let main_function = match scope_for_function(function) {
            FunctionScope::Sandbox { experiment_id, .. } => {
                let resolved = self.resolve_client(function).await?;
                let decl_marker = {
                    let sandboxes = self.sandboxes.read().await;
                    sandboxes
                        .metadata(experiment_id)
                        .map(|state| state.declaration_marker.clone())
                };
                let properties = fetch_properties(&resolved.client).await?;
                let mut annotations: Vec<_> = properties
                    .into_iter()
                    .filter(|p| {
                        decl_marker
                            .as_ref()
                            .is_none_or(|m| p["scope"].as_str() == Some(m.as_str()))
                    })
                    .collect();
                self.mark_clause_origin(&resolved.client, &resolved.function, None, &mut annotations)
                    .await;
                return Ok(json!(annotations));
            }
            FunctionScope::Main(function) => function,
        };

        let info = self.resolve_function_or_refresh(main_function).await?;
        let client = self.require_client().await?;
        let properties = fetch_properties(&client).await?;
        let mut annotations: Vec<_> = properties
            .into_iter()
            .filter(|p| p["scope"].as_str() == Some(&info.declaration))
            .collect();
        self.mark_clause_origin(&client, &info.name, None, &mut annotations)
            .await;
        Ok(json!(annotations))
    }

    /// Tag each clause with who wrote it, from the plug-in's emitter rather
    /// than from what its name looks like.
    ///
    /// A generated label is a good guess and nothing more: it says a name has
    /// the shape this server emits, not that this server emitted it. Frama-C
    /// records the emitter, the plug-in already filters on it for sandbox
    /// extraction, and getClauseOrigin returns the ACSL names our emitter
    /// wrote. Anything else on the function came from the source.
    ///
    /// Names rather than markers because the plug-in cannot produce the
    /// server's property tags: those are allocated per process when the
    /// property list is serialized. A property row carries its ACSL names, so
    /// that is the join. A name cannot collide with a source clause either,
    /// since generate_hash_label draws 32 fresh random bits per injection and
    /// the source text was written before that name existed.
    ///
    /// Advisory, and left absent rather than guessed. Injection labels
    /// requires, ensures, assert and invariant; terminates, decreases, assigns
    /// and the loop clauses go in unlabelled, so the join cannot reach them.
    /// An older plug-in answers nothing at all here, and reporting every clause
    /// as source-written would be worse than reporting none.
    async fn mark_clause_origin(
        &self,
        client: &FramaCClient,
        function: &str,
        scope: Option<&str>,
        annotations: &mut [serde_json::Value],
    ) {
        let Ok(reply) = client
            .get("plugins.ast-utils.getClauseOrigin", json!(function))
            .await
        else {
            return;
        };
        let ours: HashSet<&str> = reply["names"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|name| name.as_str())
            .collect();

        for annotation in annotations {
            // getClauseOrigin answered about one function, so a row belonging
            // to another one is not this reply's to judge. Callers that already
            // filtered pass None. The goal path does not: it holds the whole
            // project's properties, and without this every other function's
            // named clauses would be stamped source, injected ones included.
            if scope.is_some_and(|scope| annotation["scope"].as_str() != Some(scope)) {
                continue;
            }

            // A behavior is a container, not a clause, and its name is not
            // evidence of who created it: Frama-C attributes one behavior
            // record to every emitter that adds a clause to it. Measured by
            // collecting behavior names in the plug-in, which made the
            // synthetic "default!" read injected the moment a plain requires
            // landed in it. The clauses inside carry the authorship.
            if annotation["kind"].as_str() == Some("behavior") {
                continue;
            }

            // A clause with no ACSL name cannot be judged by this join, and
            // saying "source" would be a false statement in the one field whose
            // job is authorship. Measured: an injected "assigns \nothing", an
            // injected behavior and its assumes all arrive nameless, so the
            // earlier version reported three of this server's own writes as
            // source. Absent means undetermined, the same as when the request
            // itself fails.
            let named: Vec<&str> = annotation["names"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|name| name.as_str())
                .collect();
            if named.is_empty() {
                continue;
            }
            let written_here = named.iter().any(|name| ours.contains(name));
            if let Some(object) = annotation.as_object_mut() {
                object.insert(
                    "origin".to_string(),
                    json!(if written_here { "injected" } else { "source" }),
                );
            }
        }
    }

    pub async fn eva_callers_payload(&self, function: &str) -> Result<serde_json::Value, McpError> {
        let info = self.resolve_function_or_refresh(function).await?;

        let client = self.require_client().await?;
        get_eva_callers(&client, &info.declaration)
            .await
            .map_err(McpError::from)
    }

    pub async fn call_chain_payload(
        &self,
        function: &str,
        direction: &str,
        max_depth: Option<u32>,
        stop_at: Option<Vec<String>>,
    ) -> Result<serde_json::Value, McpError> {
        self.ensure_callgraph_cached().await?;

        let info = self.resolve_function_or_refresh(function).await?;
        let max_depth = max_depth.unwrap_or(5).min(20);

        // Resolve stop_at names to declaration markers
        let mut stop_markers: HashSet<String> = HashSet::new();
        if let Some(ref stop_names) = stop_at {
            for name in stop_names {
                if let Ok(si) = self.resolve_function_or_refresh(name).await {
                    stop_markers.insert(si.declaration);
                }
            }
        }

        let state = self.state.read().await;
        let mut queue: VecDeque<(String, u32)> = VecDeque::new();
        queue.push_back((info.declaration.clone(), 0));
        let mut visited: HashSet<String> = HashSet::new();
        let mut chain: Vec<serde_json::Value> = Vec::new();

        while let Some((marker, depth)) = queue.pop_front() {
            if depth > max_depth || visited.contains(&marker) {
                continue;
            }
            if depth > 0 && stop_markers.contains(&marker) {
                // Record the node but don't expand further
                continue;
            }
            visited.insert(marker.clone());

            let neighbors: Vec<&str> = match direction {
                "callers" => state.get_callers(&marker),
                "callees" => state.get_callees(&marker),
                _ => {
                    return Err(McpError::invalid_params(
                        "direction must be \"callers\" or \"callees\"",
                        None,
                    ));
                }
            };

            for neighbor in neighbors {
                let from_name = state.resolve_decl_to_name(&marker).unwrap_or("?");
                let to_name = state.resolve_decl_to_name(neighbor).unwrap_or("?");
                chain.push(json!({
                    "from": from_name,
                    "to": to_name,
                    "from_marker": marker,
                    "to_marker": neighbor,
                    "depth": depth,
                }));
                queue.push_back((neighbor.to_string(), depth + 1));
            }
        }

        Ok(json!(chain))
    }

    async fn investigation_payload(
        &self,
        property_key: &str,
        depth: Option<&str>,
        callstack: Option<u32>,
    ) -> Result<serde_json::Value, McpError> {
        self.reject_stale_marker(property_key, "get_wp_goals", json!({"want": ["alarms"]}))
            .await?;
        // Get all properties
        let client = self.require_client().await?;
        let all_props = fetch_properties(&client).await?;

        let prop = all_props
            .iter()
            .find(|p| value_marker(p) == Some(property_key))
            .cloned()
            .ok_or_else(|| {
                McpError::invalid_params(format!("property not found: {property_key}"), None)
            })?;

        let properties_by_marker = property_status_map(&all_props);
        let mut goals = fetch_wp_goals(&client).await.unwrap_or_default();
        for goal in &mut goals {
            add_identity_fields(goal);
            enrich_goal_with_property_status(goal, &properties_by_marker);
        }
        let goals_by_marker = property_status_map(&goals);
        let wp_goals = goals
            .into_iter()
            .filter_map(|mut goal| {
                if !goal_covers_property(&goal, property_key) {
                    return None;
                }
                finish_goal(&mut goal, &goals_by_marker, None);
                Some(goal)
            })
            .collect::<Vec<_>>();

        let mut result = json!({ "property": prop });
        let depth = depth.unwrap_or("normal");
        let mut values = serde_json::Value::Null;

        if depth == "quick" {
            result["diagnostic_summary"] =
                alarm_diagnostic_summary(&prop, None, &wp_goals, callstack);
            result["wp_goals"] = json!(wp_goals.clone());
            return Ok(result);
        }

        // Normal: value range query
        if let Some(kinstr) = prop["kinstr"].as_str() {
            let mut request_data = json!({"target": kinstr});
            if let Some(callstack) = callstack {
                request_data["callstack"] = json!(callstack);
            }
            if let Ok(fetched_values) = (self.require_client().await?)
                .get("plugins.eva.values.getValues", request_data)
                .await
            {
                result["values"] = fetched_values.clone();
                values = fetched_values;
            }
        }

        // Normal: callers of the enclosing function
        if let Some(scope) = prop["scope"].as_str() {
            let client = self.require_client().await?;
            if let Ok(callers) = get_eva_callers(&client, scope).await {
                result["callers"] = callers;
            }
        }

        if depth == "normal" {
            result["wp_goals"] = json!(wp_goals.clone());
            result["diagnostic_summary"] = alarm_diagnostic_summary(
                &prop,
                (!values.is_null()).then_some(&values),
                &wp_goals,
                callstack,
            );
            return Ok(result);
        }

        // Deep: all annotations on the same function
        if let Some(scope) = prop["scope"].as_str() {
            let annotations: Vec<_> = all_props
                .iter()
                .filter(|p| p["scope"].as_str() == Some(scope))
                .collect();
            result["function_annotations"] = json!(annotations);
        }
        result["wp_goals"] = json!(wp_goals.clone());
        result["diagnostic_summary"] = alarm_diagnostic_summary(
            &prop,
            (!values.is_null()).then_some(&values),
            &wp_goals,
            callstack,
        );

        Ok(result)
    }

    #[tool(
        description = "Run one whole-program verification step: load guidance when needed, suggest EVA/WP/status checks before scheduling, then ensure verification order, persist project state, lock the main project by default, list conclusions, compute ready functions, and return the next function action."
    )]
    async fn verify_program_step(
        &self,
        Parameters(params): Parameters<VerifyProgramStepParams>,
    ) -> Result<CallToolResult, McpError> {
        if params.lock_project == Some(false) {
            *self.project_locked.write().await = false;
        }

        let (project_loaded, order_missing) = {
            let state = self.state.read().await;
            let order_missing = state.project_state.as_ref().is_none_or(|project| {
                project.verification_order.is_empty() || project.scc_groups.is_empty()
            });
            (state.project_loaded, order_missing)
        };
        if !project_loaded {
            return Ok(json_result(json!({
                "status": "needs_project",
                "project_locked": *self.project_locked.read().await,
                "next_action": {
                    "tool": "reload_project",
                    "args": {},
                    "reason": "No project loaded. Load C source files first with reload_project.",
                    "blockers": ["project_not_loaded"],
                    "confidence": "high",
                },
            })));
        }

        if order_missing {
            // Called for the order it computes into session state, not for what
            // it answers. Serializing that answer only to drop it is what the
            // tool_result_json here used to do.
            self.compute_topological_order(Parameters(ComputeTopologicalOrderParams {}))
                .await?;
        }

        let (
            verification_order,
            scc_groups,
            conclusions,
            eva_completed,
            wp_completed,
            defined_functions,
            done,
            in_progress,
            blocked_functions,
        ) = {
            let state = self.state.read().await;
            let project_state = state
                .project_state
                .clone()
                .unwrap_or_else(crate::state::ProjectVerificationState::default);
            let conclusions = state.list_conclusions(None);
            let eva_completed = state.eva_completed;
            let wp_completed = state.wp_completed;
            let defined_functions = state
                .functions
                .values()
                .filter(|function| function.defined)
                .map(|function| function.name.clone())
                .collect::<Vec<_>>();

            // Stored conclusions are the only record of per-function progress.
            // BTreeSet keeps all three lists sorted and deduplicated once the
            // caller's own in_progress names merge in below, so none needs a
            // later sort. Order is not cosmetic here: conclusions arrive from a
            // HashMap, and the blocked list is previewed rather than sent
            // whole, so an unordered one would show a different sample of the
            // same state on every call.
            let mut done = std::collections::BTreeSet::new();
            let mut in_progress = std::collections::BTreeSet::new();
            let mut blocked_functions = std::collections::BTreeSet::new();
            for conclusion in &conclusions {
                match conclusion.status {
                    crate::state::VerificationStatus::Verified => {
                        done.insert(conclusion.function.clone());
                    }
                    crate::state::VerificationStatus::InProgress => {
                        in_progress.insert(conclusion.function.clone());
                    }
                    crate::state::VerificationStatus::Failed
                    | crate::state::VerificationStatus::Unsound
                    | crate::state::VerificationStatus::BlockedOnCallee => {
                        blocked_functions.insert(conclusion.function.clone());
                    }
                }
            }
            for function in params.in_progress.unwrap_or_default() {
                in_progress.insert(function);
            }

            (
                project_state.verification_order,
                project_state.scc_groups,
                conclusions,
                eva_completed,
                wp_completed,
                defined_functions,
                done.into_iter().collect::<Vec<_>>(),
                in_progress.into_iter().collect::<Vec<_>>(),
                blocked_functions,
            )
        };

        let project_state_persist = {
            let mut state = self.state.write().await;
            state.project_state_mut().verification_order = verification_order.clone();
            state.project_state.clone()
        };
        let project_state_persisted = match project_state_persist {
            Some(project) => match persist_program_state(&project) {
                Ok(()) => json!({"stored": true}),
                Err(error) => json!({"stored": false, "persist_error": error.to_string()}),
            },
            None => json!({"stored": false}),
        };

        let ready_functions = tool_result_json(
            self
                .get_ready_functions(Parameters(GetReadyFunctionsParams {
                    done: done.clone(),
                    in_progress: in_progress.clone(),
                }))
                .await?,
        );

        // The writer takes the WP transaction lock too: setting the flag
        // declares that no WP run is mutating the main instance from here on,
        // and without the lock that declaration can go out while a run that
        // rechecked the flag is still mid-flight. Queuing behind it makes the
        // ordering real; the recheck in run_wp closes the other half, a run
        // starting after the flag is already set. This can wait as long as a
        // run can; cancel_wp_queue takes no lock and remains the escape.
        if params.lock_project != Some(false) {
            let _wp_op_guard = self.main_wp_lock.lock().await;
            *self.project_locked.write().await = true;
        }
        let project_locked = *self.project_locked.read().await;

        let defined: std::collections::HashSet<&str> =
            defined_functions.iter().map(String::as_str).collect();
        let done_set: std::collections::HashSet<&str> = done.iter().map(String::as_str).collect();
        let all_done =
            !defined.is_empty() && defined.iter().all(|function| done_set.contains(function));
        let mut frontier = defined_functions
            .iter()
            .filter(|function| !done_set.contains(function.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        frontier.sort();
        let ready_count = ready_functions
            .as_array()
            .map(|ready| ready.len())
            .unwrap_or(0);
        let ready_functions_preview = ready_functions
            .as_array()
            .map(|ready| {
                serde_json::Value::Array(
                    ready
                        .iter()
                        .take(VERIFY_PROGRAM_STEP_READY_PREVIEW_ITEMS)
                        .cloned()
                        .collect(),
                )
            })
            .unwrap_or_else(|| ready_functions.clone());
        let ready_functions_omitted =
            ready_count.saturating_sub(VERIFY_PROGRAM_STEP_READY_PREVIEW_ITEMS);
        let frontier_count = frontier.len();
        let frontier_preview = frontier
            .iter()
            .take(VERIFY_PROGRAM_STEP_READY_PREVIEW_ITEMS)
            .cloned()
            .collect::<Vec<_>>();
        let frontier_omitted =
            frontier_count.saturating_sub(VERIFY_PROGRAM_STEP_READY_PREVIEW_ITEMS);
        let progress = json!({
            "defined_count": defined_functions.len(),
            "done_count": done.len(),
            "frontier_count": frontier_count,
            "in_progress_count": in_progress.len(),
            "blocked_count": blocked_functions.len(),
            "ready_count": ready_count,
            "verification_order_count": verification_order.len(),
            "scc_group_count": scc_groups.len(),
            "conclusion_count": conclusions.len(),
            "eva_completed": eva_completed,
            "wp_completed": wp_completed,
        });
        let mut next_action = if all_done {
            json!({
                "status": "done",
                "tool": null,
                "args": {},
                "reason": "All defined functions have consumable conclusions.",
                "blockers": [],
                "confidence": "high",
            })
        } else if !blocked_functions.is_empty() {
            json!({
                "tool": "verify_program_step",
                "args": {},
                "reason": "One or more functions have non-consumable terminal conclusions; fix or revise them before scheduling callers.",
                "blockers": ["blocked_functions"],
                "blocked_functions": blocked_functions,
                "confidence": "high",
            })
        } else if let Some(function) = ready_functions
            .as_array()
            .and_then(|ready| ready.first())
            .and_then(|entry| entry["function"].as_str())
        {
            json!({
                "tool": "create_sandbox",
                "args": {"function": function},
                "reason": "A function is ready because all required callees have consumable conclusions; create a sandbox, validate and inject annotations there, then store a conclusion and merge verified annotations.",
                "blockers": [],
                "confidence": "high",
            })
        } else {
            json!({
                "tool": "verify_program_step",
                "args": {"in_progress": in_progress},
                "reason": "No function is ready yet; wait for in-progress function verification or update conclusions.",
                "blockers": ["no_ready_functions"],
                "confidence": "medium",
            })
        };

        // The blocked list is the one unbounded thing an action carries, and
        // the same rule that previews the two lists beside it applies here.
        // Every other branch has no such field and this leaves it untouched.
        if let Some(action) = next_action.as_object_mut() {
            omit_preview_rows(
                action,
                "blocked_functions",
                "blocked_functions_omitted",
                VERIFY_PROGRAM_STEP_READY_PREVIEW_ITEMS,
            );
        }

        let response = finish_verify_program_step_response(json!({
            "project_locked": project_locked,
            "initialized_order": order_missing,
            "progress": progress,
            "frontier": frontier_preview,
            "frontier_omitted": frontier_omitted,
            "ready_functions": ready_functions_preview,
            "ready_functions_omitted": ready_functions_omitted,
            "project_state_persisted": project_state_persisted,
            "next_action": next_action,
        }));
        Ok(json_result(response))
    }

    /// The three payloads that only a separate Frama-C process can produce.
    ///
    /// Each is None when the caller did not ask for it, and an "unavailable"
    /// payload when they did but no project files could be found: that
    /// distinction is the difference between a question not asked and a
    /// question that could not be answered.
    async fn external_wp_payloads(
        &self,
        function: &str,
        input: Option<(Vec<String>, ProjectLoadOptions, bool)>,
        include_wp_print: bool,
        include_why3_dump: bool,
        include_counter_examples: bool,
    ) -> (
        Option<serde_json::Value>,
        Option<serde_json::Value>,
        Option<serde_json::Value>,
    ) {
        let unavailable = |what: &str| {
            json!({
                "status": "unavailable",
                "reason": format!("no loaded project files were available for {what}"),
            })
        };
        let wp_print_payload = match (include_wp_print, input.as_ref()) {
            (false, _) => None,
            (true, Some((files, options, rte))) => {
                Some(run_wp_print(&self.frama_c_path, files, options, *rte, function).await)
            }
            (true, None) => Some(unavailable("wp-print")),
        };
        let why3_dump_payload = match (include_why3_dump, input.as_ref()) {
            (false, _) => None,
            (true, Some((files, options, rte))) => {
                Some(run_why3_dump(&self.frama_c_path, files, options, *rte, function).await)
            }
            (true, None) => Some(unavailable("why3 dump")),
        };
        let counter_examples_payload = match (include_counter_examples, input.as_ref()) {
            (false, _) => None,
            (true, Some((files, options, rte))) => Some(
                run_wp_counter_examples(&self.frama_c_path, files, options, *rte, function).await,
            ),
            (true, None) => Some(unavailable("counter examples")),
        };
        (
            wp_print_payload,
            why3_dump_payload,
            counter_examples_payload,
        )
    }

    async fn wp_goal_details_payload(
        &self,
        function: &str,
        include_wp_print: bool,
        include_why3_dump: bool,
        include_counter_examples: bool,
    ) -> Result<serde_json::Value, McpError> {
        let resolved = self.resolve_client(function).await?;
        let external_wp_input = if include_wp_print || include_why3_dump || include_counter_examples
        {
            if let Some(experiment_id) = resolved.experiment_id.as_deref() {
                let sandboxes = self.sandboxes.read().await;
                sandboxes.metadata(experiment_id).map(|metadata| {
                    (
                        vec![metadata.sandbox_dir.join("sandbox.c").display().to_string()],
                        ProjectLoadOptions::default(),
                        true,
                    )
                })
            } else {
                self.main_frama_c_state
                    .lock()
                    .await
                    .as_ref()
                    .map(|state| {
                        (
                            state.files.clone(),
                            state.project_options.clone(),
                            state.project_options.rte,
                        )
                    })
            }
        } else {
            None
        };
        let (wp_print_payload, why3_dump_payload, counter_examples_payload) = self
            .external_wp_payloads(
                &resolved.function,
                external_wp_input,
                include_wp_print,
                include_why3_dump,
                include_counter_examples,
            )
            .await;
        let mut result = resolved
            .client
            .get(
                "plugins.ast-utils.getVcDetails",
                json!({"function": resolved.function}),
            )
            .await
            .map_err(McpError::from)?;
        let function_marker = if resolved.experiment_id.is_some() {
            reload_fetch(
                &resolved.client,
                "kernel.ast.reloadFunctions",
                "kernel.ast.fetchFunctions",
            )
            .await?
            .iter()
            .find_map(|function| {
                if function.get("name").and_then(|v| v.as_str()) == Some(resolved.function.as_str())
                {
                    function
                        .get("decl")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                } else {
                    None
                }
            })
        } else {
            Some(
                self.resolve_function_or_refresh(&resolved.function)
                    .await?
                    .declaration,
            )
        };
        let properties = fetch_properties(&resolved.client).await?;
        let properties_by_marker = property_status_map(&properties);
        let current_assigns =
            current_assigns_from_properties(&properties, function_marker.as_deref());
        let conclusion = {
            let state = self.state.read().await;
            state.get_conclusion(&resolved.function).cloned()
        };

        // Through fetch_wp_goals like every other goal fetch, not reload_fetch
        // directly: this path returned goals with no from_cache at all, so a
        // want ["vc"] read was the one place a caller could not tell a replayed
        // verdict from a computed one.
        let mut goals = fetch_wp_goals(&resolved.client).await?;
        for goal in &mut goals {
            add_identity_fields(goal);
            enrich_goal_with_property_status(goal, &properties_by_marker);
        }
        let goals_by_marker = property_status_map(&goals);
        for goal in &mut goals {
            finish_goal(goal, &goals_by_marker, Some(&resolved.function));

            // The same split the goal list uses, so failure_classification
            // means one thing across this tool rather than two. What differs is
            // that nothing is deduplicated here: this path answers an explicit
            // want ["vc"] for a handful of goals read one at a time, so every
            // goal carries its own advice and none of them has to resolve a key
            // against a sibling.
            if goal_needs_failure_classification(goal) {
                let per_goal = goal_classification_with_own_advice(goal, Some(&resolved.function));
                if let Some(object) = goal.as_object_mut() {
                    object.insert("failure_classification".to_string(), per_goal);
                }
            }
        }
        let goals_by_wpo = goals
            .iter()
            .filter_map(|goal| {
                goal.get("wpo_id")
                    .or_else(|| goal.get("wpo"))
                    .and_then(|v| v.as_str())
                    .map(|wpo| (wpo.to_string(), goal.clone()))
            })
            .collect::<HashMap<_, _>>();
        let vc_result = if result
            .get("result")
            .and_then(|inner| inner.get("vcs"))
            .is_some()
        {
            result.get_mut("result").unwrap()
        } else {
            &mut result
        };
        if let Some(obj) = vc_result.as_object_mut() {
            obj.insert("current_assigns".to_string(), json!(current_assigns));
            obj.insert(
                "conclusion".to_string(),
                conclusion.map_or(serde_json::Value::Null, |conclusion| json!(conclusion)),
            );
            if let Some(payload) = &wp_print_payload {
                obj.insert("wp_print".to_string(), payload.clone());
            }
            if let Some(payload) = &why3_dump_payload {
                obj.insert("why3_dump".to_string(), payload.clone());
            }
            if let Some(payload) = &counter_examples_payload {
                obj.insert("counter_examples".to_string(), payload.clone());
            }
        }
        if let Some(vcs) = vc_result.get_mut("vcs").and_then(|v| v.as_array_mut()) {
            enrich_vcs_with_goals(
                vcs,
                function_marker.as_deref(),
                &resolved.function,
                &goals_by_wpo,
            );
            if let Some(blocks) = wp_print_payload
                .as_ref()
                .and_then(|payload| payload.get("blocks"))
                .and_then(|blocks| blocks.as_array())
            {
                attach_wp_print_blocks(vcs, blocks);
            }
            if let Some(warnings) = wp_print_payload
                .as_ref()
                .and_then(|payload| payload.get("warnings"))
                .and_then(|warnings| warnings.as_array())
            {
                enrich_semantic_suggestions(vcs, warnings);
            }
            if let Some(files) = why3_dump_payload
                .as_ref()
                .and_then(|payload| payload.get("files"))
                .and_then(|files| files.as_array())
            {
                attach_why3_dumps(vcs, files);
            }
        }
        Ok(result)
    }
}

/// Collapse an array to the entries worth reading plus a count of the rest.
///
/// `keep` decides what stays in full. The counts are keyed by whatever `bucket`
/// returns, so a caller reading only the summary still learns the shape of what
/// was dropped rather than just a number.
fn summarize_entries(
    entries: &[serde_json::Value],
    keep: impl Fn(&serde_json::Value) -> bool,
    bucket: impl Fn(&serde_json::Value) -> String,
) -> serde_json::Value {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut needing_attention = 0usize;
    let mut kept: Vec<serde_json::Value> = Vec::new();
    for entry in entries {
        *counts.entry(bucket(entry)).or_default() += 1;
        if !keep(entry) {
            continue;
        }
        needing_attention += 1;
        if kept.len() < CHECK_SUMMARY_PREVIEW_ITEMS {
            kept.push(entry.clone());
        }
    }
    json!({
        "total": entries.len(),
        "counts": counts,
        "shown": kept.len(),
        "omitted": entries.len() - kept.len(),
        "needing_attention": needing_attention,
        "entries": kept,
    })
}

/// Summarize an analysis result, unless the analysis never ran.
///
/// Null in, null out. Summarizing a null answers {total: 0}, which reads as
/// "looked, found nothing" and is the one thing a check payload must never say
/// about work it skipped.
fn summarize_unless_skipped(
    value: &serde_json::Value,
    keep: impl Fn(&serde_json::Value) -> bool,
    bucket: impl Fn(&serde_json::Value) -> String,
) -> serde_json::Value {
    if value.is_null() {
        return serde_json::Value::Null;
    }
    let entries = value.as_array().map(Vec::as_slice).unwrap_or_default();
    summarize_entries(entries, keep, bucket)
}

fn goal_summary_bucket(goal: &serde_json::Value) -> String {
    format!(
        "{}/{}",
        goal.get("goal_kind")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown"),
        goal.get("normalized_status")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown"),
    )
}

fn alarm_summary_bucket(alarm: &serde_json::Value) -> String {
    format!(
        "{}/{}",
        alarm
            .get("alarm")
            .or_else(|| alarm.get("kind"))
            .and_then(|value| value.as_str())
            .unwrap_or("unknown"),
        property_normalized_status(alarm),
    )
}
