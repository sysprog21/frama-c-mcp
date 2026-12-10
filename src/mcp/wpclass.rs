use std::collections::HashMap;

use serde_json::json;

use crate::state::sha256_hex;

pub fn classify_wp_goal(goal: &serde_json::Value) -> (String, Option<String>) {
    use std::sync::OnceLock;
    static HASH_RE: OnceLock<regex::Regex> = OnceLock::new();
    let hash_re = HASH_RE.get_or_init(|| {
        // hash_label naming convention is (re|en|as|li|la|lv|at|an)_[0-9a-f]{8};
        // generate_hash_label is where those labels are produced.
        regex::Regex::new(r"\b((?:re|en|as|li|la|lv|at|an)_[0-9a-f]{8})(?:\b|_)").unwrap()
    });

    // Read off the goal id, not the label, and first: a terminates goal's label
    // names no keyword below, so it used to fall through to "spec" while its
    // failure classification said "terminates", and one payload carried two
    // kinds for one goal. The function's own name is cut off first, so a
    // function named "x_terminates_parts" does not make every goal of its own a
    // terminates goal.
    if goal_id_after_owner(goal).is_some_and(is_terminates_goal) {
        return ("terminates".into(), None);
    }

    let name = goal
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let name_lc = name.to_ascii_lowercase();
    let goal_id = if name.is_empty() {
        super::wp_goal_identity(goal).unwrap_or_default()
    } else {
        name
    };

    // RTE class (obligation automatically inserted by WP; the name contains
    // feature keywords)
    if name_lc.contains("signed_overflow")
        || name_lc.contains("unsigned_overflow")
        || name_lc.contains("integer_overflow")
        || name_lc.contains("downcast")
    {
        return ("rte_overflow".into(), None);
    }
    if name_lc.contains("index_in_bound")
        || name_lc.contains("index_bound")
        || name_lc.contains("array_bound")
    {
        return ("rte_bound".into(), None);
    }
    if name_lc.contains("division_by_zero")
        || name_lc.contains("div_by_zero")
        || name_lc.contains("modulo")
    {
        return ("rte_division".into(), None);
    }
    if name_lc.contains("mem_access")
        || name_lc.contains("initialization")
        || name_lc.contains("dangling")
        || name_lc.contains("pointer_validity")
        || name_lc.starts_with("assertion 'rte,pointer_value'")
        || name_lc == "rte,pointer_value"
        || pointer_value_goal_id(goal_id)
    {
        return ("rte_pointer".into(), None);
    }
    if name_lc.contains("shift") {
        return ("rte_shift".into(), None);
    }

    // hash_label mode: pred_name label injected by annotation insertion
    if let Some(cap) = hash_re.captures(name).and_then(|caps| caps.get(1)) {
        return ("spec".into(), Some(cap.as_str().to_string()));
    }

    // User-written assert (in source code, no hash_label)
    if name_lc.contains("assertion") || name_lc.contains("user assert") {
        return ("user_assert".into(), None);
    }

    // Default spec (Pre / Post / Assigns / Invariant, etc., if hash_label is
    // not noted)
    ("spec".into(), None)
}

/// WP's generated pointer guard ID, including renumbered and split goals.
fn pointer_value_goal_id(id: &str) -> bool {
    if !id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') {
        return false;
    }
    let Some((_, suffix)) = id.rsplit_once("_assert_rte_pointer_value") else {
        return false;
    };
    suffix.is_empty()
        || suffix.strip_prefix('_').is_some_and(|suffix| {
            suffix.split('_').all(|part| {
                let digits = part.strip_prefix("part").unwrap_or(part);
                !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
            })
        })
}

/// Which failure this is, and what to write about it.
///
/// Ordered, and the order is the finding: a timeout is read before anything
/// about the goal's text, because a prover that ran out of time has not told
/// us what is wrong with the annotation. Setup failures come next for the same
/// reason. Only past those does the text of the goal decide.
fn classify_failure_reason(
    normalized_status: &str,
    raw_status: &str,
    goal_kind: &str,
    name: &str,
    text: &str,
    from_cache: bool,
    push_evidence: &mut impl FnMut(&str, serde_json::Value),
) -> (&'static str, &'static str, &'static str) {
    // A terminates goal that timed out, and only that: it is the measured shape
    // of a missing measure. A FAILED or setup-shaped one is a backend or
    // configuration fault like any other goal's and falls through to those
    // branches, which send the caller to self_check rather than to a variant.
    let terminates_timed_out = goal_kind == "terminates"
        && (crate::mcp::status::status_is_timeout(normalized_status)
            || crate::mcp::status::status_is_timeout(raw_status));
    let classification = if terminates_timed_out {
        // Ahead of the timeout branch, because that is how these arrive.
        // Measured on Frama-C 33: a loop with no variant and a recursion with
        // no decreases both leave their terminates goal as Timeout, and no
        // budget closes it, since the fact the prover would need was never
        // written. The default "terminates \true" is proved as if written.
        push_evidence("goal_kind", json!(goal_kind));
        (
            "termination_unproved",
            "high",
            "This is the function's terminates obligation, which Frama-C 33 generates for the \
             default \"terminates \\true\" as if it were written, and a longer timeout will not \
             close it. One of three things is missing: a loop variant on a loop in the body, a \
             decreases clause on a recursive function (WP warns \"Missing decreases clause\"), \
             or a terminates clause on a callee that may not return. Add the measure, or state \
             the condition under which the function terminates as its own terminates clause.",
        )
    } else if crate::mcp::status::status_is_timeout(normalized_status)
        || crate::mcp::status::status_is_timeout(raw_status)
    {
        push_evidence("normalized_status", json!(normalized_status));
        (
            "timeout",
            "high",

            // Not "retry with a higher timeout". A TIMEOUT status does not say
            // whether the goal is slow or unprovable in this memory model: a
            // prover that cannot discharge a goal grinds until the budget ends
            // rather than answering "unknown", so both look identical here.
            // Re-running at a multiple of the budget and diffing the unproved
            // set is what tells them apart, and run_wp does exactly that when
            // retry_unproved is set. Reach for a bigger budget only if that
            // diff is non-empty; otherwise the budget is not what is missing.
            if goal_kind.starts_with("rte_") {
                // The same advice, ending somewhere concrete. "Read the VC" is
                // the right instruction and the wrong altitude for a
                // runtime-error check: the VC is a sequent, while
                // rte_obligations hands back the one predicate that is open and
                // a drafted requires for it. Without this the branch reads as
                // "raise the budget", which is the loop a stuck RTE goal
                // invites: retried at six times the budget it does not move,
                // and the next thing tried is an invariant guessed from the
                // goal name.
                "Set retry_unproved to tell a slow goal from an unprovable one: it re-runs at double the budget and reports which flip. If none flip, more time is not the fix. This one is a runtime-error check, so read the goal's own predicate rather than its name: the name's trailing number counts siblings from one statement and names none of them, while the predicate says which access is open. context {want: [\"rte_obligations\"]} adds the drafted requires, which no goal carries, and is the fallback when this goal carries no predicate either."
            } else {
                "Set retry_unproved to tell a slow goal from an unprovable one: it re-runs at double the budget and reports which flip. If none flip, more time is not the fix -- read the VC; a fact it seems to lack is a hypothesis to test, not a diagnosis from the timeout."
            },
        )
    } else if text.contains("prover")
        && (text.contains("not found")
            || text.contains("unknown")
            || text.contains("missing")
            || text.contains("not available"))
    {
        push_evidence("goal_text", json!(name));
        (
            "missing_prover",
            "high",
            "Inspect capabilities and prover setup before changing annotations.",
        )
    } else if text.contains("why3")
        && (text.contains("config")
            || text.contains("configuration")
            || text.contains("not configured")
            || text.contains("no prover")
            || text.contains("not found"))
    {
        push_evidence("goal_text", json!(name));
        (
            "missing_why3_config",
            "high",
            "Run self_check and configure Why3 provers before changing annotations.",
        )
    } else if text.contains("rejected") || text.contains("reject") {
        push_evidence("goal_text", json!(name));
        (
            "request_rejected",
            "high",
            "Run self_check and inspect Frama-C request compatibility before changing annotations.",
        )
    } else if normalized_status == "failed"
        || [
            "internal",
            "exception",
            "rejected",
            "server error",
            "plugin error",
        ]
        .iter()
        .any(|needle| text.contains(needle))
    {
        // Where a Why3 abort lands, and the reason there is no branch above
        // matching the abort text: the goal record does not carry it. WP words
        // the abort as a warning on the message stream, and the record it
        // leaves behind is a bare FAILED, so the status is the whole signal a
        // per-goal classifier gets. A text matcher here would read the goal's
        // own serialization, find no anomaly in it, and never fire.
        push_evidence("normalized_status", json!(normalized_status));
        (
            "internal_error",
            "high",
            "No prover returned a verdict, so this is not evidence that the C code or ACSL is wrong. A goal record says only FAILED; the reason is on the message stream, which check reports as wp_backend_diagnosis and context {want: [\"messages\"]} returns directly. If that names a Why3 anomaly, try the other memory model before touching the annotation: on Frama-C 33 a pointer cast reaching the goal aborts Why3 under Typed+nocast and proves under Typed+cast.",
        )
    } else if goal_kind.starts_with("rte_") {
        push_evidence("goal_kind", json!(goal_kind));
        (
            "rte",
            "high",
            "The obligation is a runtime-error check, so the fix is a fact the caller must \
             guarantee or the code must establish: the requires that rules the value out, an \
             assert that carries the fact to this point, or a loop invariant that keeps the index \
             in range. Strengthening the postcondition will not close it. \
             Read the goal's own predicate to choose which: the goal usually carries one, \
             and the open access then reads as \\valid(p + i) directly. Do not work from the \
             goal name, which cannot distinguish siblings: the trailing number in mem_access_7 \
             counts checks generated from one statement and names none of them. Guessing an \
             invariant from the name costs a proof run per guess and does not converge. \
             context {want: [\"rte_obligations\"]} covers both gaps: it drafts the requires, \
             which no goal carries, and it is the fallback for the goals whose property row \
             supplied no predicate to copy.",
        )
    } else if [
        "unsupported",
        "unbound",
        "unknown predicate",
        "unknown logic",
    ]
    .iter()
    .any(|needle| text.contains(needle))
    {
        push_evidence("goal_text", json!(name));
        (
            "unsupported_predicate",
            "medium",
            "Two different faults share this branch. If the name is unbound, it has no \
             definition in scope: declare the predicate or logic function, or include the header \
             that does. If WP could not encode the construct, replace it with one the memory \
             model handles: a quantifier over an integer range rather than over a set, an explicit \
             valid_read over the range you index, or a named predicate whose definition is \
             first-order. Under Typed+nocast a pointer cast is the usual culprit.",
        )
    } else if text.contains("call") && text.contains("requires") {
        push_evidence("goal_text", json!(name));
        (
            "callee_requires_too_strict",
            "high",
            "The callee's requires is not established at this call. Either the caller carries \
             the fact to the call site, as its own requires or an assert before the call, or the \
             callee asks for more than it needs and its requires should be weakened.",
        )
    } else if text.contains("behavior")
        && (text.contains("complete") || text.contains("disjoint") || text.contains("partition"))
    {
        push_evidence("goal_text", json!(name));
        (
            "incomplete_behavior_partition",
            "medium",
            "The behaviors do not cover the input space the way the clauses claim. Add the \
             behavior for the case nothing assumes, or drop the complete behaviors clause that \
             promises a partition the assumes do not form. Disjointness fails the other way: two \
             assumes overlap and one has to be narrowed.",
        )
    } else if (text.contains("call") || text.contains("callee"))
        && (text.contains("ensures") || text.contains("post"))
    {
        push_evidence("goal_text", json!(name));
        (
            "callee_contract_too_weak",
            "medium",
            "The callee's ensures does not say enough for the caller's goal. Strengthen the \
             callee contract to state what it actually establishes and re-prove the callee; \
             assuming the fact in the caller would be assuming what nothing checks.",
        )
    } else if text.contains("loop") && (text.contains("assigns") || text.contains("frame")) {
        push_evidence("goal_text", json!(name));
        (
            "weak_loop_assigns",
            "medium",
            "The loop writes something its assigns does not list, so WP cannot tell what \
             survives the loop. List every location the body writes, the induction variable \
             included, and nothing more. Both directions cost: WP havocs everything the clause \
             lists, so a location named but not written loses its facts across the loop just as \
             one written but not named does.",
        )
    } else if text.contains("loop") && text_has_word(text, "variant") {
        push_evidence("goal_text", json!(name));
        (
            "weak_loop_variant",
            "medium",
            "The variant must be an integer expression that stays non-negative and strictly \
             decreases on every iteration. Both halves fail the same way here: an expression that \
             can go negative, and one that decreases on only some paths through the body.",
        )
    } else if text.contains("loop") && text.contains("invariant") {
        push_evidence("goal_text", json!(name));
        (
            "weak_loop_invariant",
            "medium",
            "A loop invariant has to hold on entry and survive the body, and the two fail \
             differently. Failing on entry means it claims something the code has not done yet. \
             Failing on preservation means it is too weak to imply itself after one iteration, \
             and it usually needs the missing conjunct about what the body just did.",
        )
    } else if text.contains("assigns") || text.contains("frame") {
        push_evidence("goal_text", json!(name));
        (
            "bad_assigns",
            "medium",
            "The assigns clause and the code disagree about what is written. Either the \
             function writes a location the clause omits, which loses every fact about it, or the \
             clause lists one the function leaves alone, which weakens every caller for nothing.",
        )
    } else if text.contains("post") || text.contains("ensures") {
        push_evidence("goal_text", json!(name));
        (
            "weak_ensures",
            "medium",
            "The postcondition does not follow from what the body establishes. Work back from \
             the VC: either the code does not achieve the claim, or the facts that would prove it \
             were lost at a loop boundary or a call, and the invariant or the callee contract is \
             where they have to be reinstated.",
        )
    } else if text.contains("precondition") || text.contains("requires") {
        push_evidence("goal_text", json!(name));
        (
            "missing_requires",
            "medium",
            "The proof needs a fact no caller is obliged to supply. Add it as a requires so \
             callers carry the obligation, or establish it in the body if the function can. \
             Assuming it silently is the one option that proves nothing.",
        )
    } else {
        // Everything unclassified, including plain unknown/noresult/invalid.
        push_evidence("normalized_status", json!(normalized_status));
        (
            "prover_unknown",
            "low",
            "Unknown is not a timeout and not a solver failure: no prover decided this goal. Read the sequent; a fact it lacks is a hypothesis to test, not a diagnosis from the status.",
        )
    };

    if from_cache {
        push_evidence("from_cache", json!(true));

        // Scored down here and explained in wp_timeout_triage, which is the
        // per-goal field a caller already reads for "why is this verdict weak".
        // Appending the sentence to the reason instead cost 471 bytes on every
        // classified goal, twice, and for a replayed timeout it was duplicating
        // a string the same payload already carried; the stdio payload budget
        // caught it. A constant repeated per goal belongs in neither half of a
        // split classification.
        (classification.0, "low", classification.2)
    } else {
        classification
    }
}

/// A goal's WP id with the "<model>_<function>" prefix cut off, keeping the
/// underscore that follows it, so a reader of the goal's kind reads only the
/// part WP derives from the property. Read whole, a function named
/// "parse_rte_header" put
/// every one of its goals under memory safety, and a failing postcondition
/// there left "functional" holding. The whole id when the goal names no
/// function or the id does not contain it.
pub fn goal_id_after_owner(goal: &serde_json::Value) -> Option<&str> {
    let id = super::wp_goal_identity(goal)?;
    let tail = goal_owner_name(goal)
        .and_then(|owner| {
            let at = id.find(&format!("_{owner}_"))?;
            Some(&id[at + owner.len() + 1..])
        })
        .unwrap_or(id);
    Some(tail)
}

/// Whether a WP goal name is a function's terminates obligation, written
/// "<model>_<function>_terminates" or split as "..._terminates_part<n>".
pub fn is_terminates_goal(name: &str) -> bool {
    name.ends_with("_terminates") || name.contains("_terminates_part")
}

pub fn classify_wp_failure_from_goal(
    goal: &serde_json::Value,
    function: Option<&str>,
) -> serde_json::Value {
    let normalized_status = crate::mcp::status::consolidated_status(goal).unwrap_or("unknown");
    let raw_status = crate::mcp::status::raw_status(goal).unwrap_or(normalized_status);
    let inferred_goal_kind;
    let goal_kind = if let Some(kind) = goal.get("goal_kind").and_then(|value| value.as_str()) {
        kind
    } else {
        let (kind, _) = classify_wp_goal(goal);
        inferred_goal_kind = kind;
        inferred_goal_kind.as_str()
    };
    let name = goal
        .get("name")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let property = goal
        .get("property")
        .or_else(|| goal.get("property_marker"))
        .or_else(|| goal.get("wpo"))
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let text = format!("{} {} {}", name, property, goal).to_ascii_lowercase();
    let mut evidence = Vec::new();
    let mut push_evidence = |field: &str, value: serde_json::Value| {
        evidence.push(json!({"field": field, "value": value}));
    };
    let timeout_triage = wp_timeout_triage_from_goal(goal);
    let triage_kind = timeout_triage
        .get("kind")
        .and_then(|value| value.as_str())
        .unwrap_or("none");

    let (category, confidence, reason) = classify_failure_reason(
        normalized_status,
        raw_status,
        goal_kind,
        name,
        &text,
        goal_is_from_cache(goal) == Some(true),
        &mut push_evidence,
    );
    let failure_kind = wp_failure_kind(category, triage_kind);

    let finding = proofread_finding_from_wp_failure(
        goal,
        WpFailure {
            function,
            category,
            confidence,
            reason,
            evidence: &evidence,
            goal_kind,
            raw_status,
            normalized_status,
        },
    );
    let report = proofread_report(vec![finding]);
    let top_finding = report
        .get("findings")
        .and_then(|findings| findings.as_array())
        .and_then(|findings| findings.first())
        .cloned()
        .unwrap_or_else(|| json!(null));
    let action_reason = proofread_action_reason(&top_finding, reason);
    let runtime_check_suggestion = runtime_check_suggestion(category, goal_kind);
    let semantic_verdict = semantic_wp_verdict(category, &runtime_check_suggestion);

    let next_tool = match failure_kind {
        // Nothing about the toolchain is answered by reading a VC, so all four
        // go to self_check. The category split that used to sit under the
        // fallback is gone with them: both of its arms built the same
        // get_wp_goals call.
        "missing_prover" | "missing_why3_config" | "request_rejected" | "frama_c_internal" => {
            json!({
                "tool": "self_check",
                "args": {},
                "reason": action_reason,
            })
        }
        _ => function.map_or_else(
            || json!({"tool": "get_wp_goals", "args": {}, "reason": action_reason}),
            |function| json!({"tool": "get_wp_goals", "args": {"want": ["vc"], "function": function}, "reason": action_reason}),
        ),
    };
    let mut next_action = next_tool;
    if let Some(obj) = next_action.as_object_mut() {
        obj.insert("blockers".to_string(), json!([]));
        obj.insert("confidence".to_string(), json!(confidence));
        obj.insert("finding".to_string(), proofread_finding_ref(&top_finding));
        if !runtime_check_suggestion.is_null() {
            obj.insert(
                "runtime_check_suggestion".to_string(),
                runtime_check_suggestion.clone(),
            );
        }
    }

    json!({
        "category": category,
        "failure_kind": failure_kind,
        "confidence": confidence,
        "status": raw_status,
        "normalized_status": normalized_status,
        "goal_kind": goal_kind,
        "evidence": evidence,

        // One name, not two. This carried the same object under both for a
        // while, which cost over 6 KB across a 16-goal reply for nothing: the
        // values were byte-identical, so a caller reading either got the same
        // answer and every caller paid for both.
        "next_action": next_action,
        "wp_timeout_triage": timeout_triage,
        "proofread_report": report,
        "runtime_check_suggestion": runtime_check_suggestion,
        "semantic_verdict": semantic_verdict,
    })
}

fn semantic_wp_verdict(
    category: &str,
    runtime_check_suggestion: &serde_json::Value,
) -> serde_json::Value {
    let (kind, plain_language, next_tool) = match category {
        // Not "specification_too_weak", which is what this arm used to answer
        // and is the conclusion these categories exist to prevent. Every one of
        // them means no prover reached a verdict, so an agent branching on
        // "kind" was being sent to strengthen an annotation that nothing had
        // judged. The plain language below always said as much; only the
        // machine-readable field disagreed with it. "timeout" is deliberately
        // not here, though it used to be. The routing match above sends a
        // timeout to get_wp_goals, because its failure kind is prover_timeout
        // rather than one of the four toolchain kinds, so naming it
        // backend_unavailable put next_tool: self_check beside next_action:
        // get_wp_goals in one payload. A prover that ran out of time did run;
        // self_check has nothing to tell you about it.
        "missing_prover" | "missing_why3_config" | "request_rejected" | "internal_error" => (
            "backend_unavailable",
            "WP was blocked by prover, request, or Frama-C setup; no code verdict is available until that is fixed.",
            "self_check",
        ),
        _ if !runtime_check_suggestion.is_null() => (
            "needs_e_acsl_counterexample",
            "WP alone cannot prove whether the specification is too weak, the specification is wrong, or the code really violates the property; collect an E-ACSL counterexample before reporting an implementation defect.",
            "self_check",
        ),
        "prover_unknown" => (
            "specification_too_weak",
            "WP did not provide enough semantic evidence; inspect the VC before changing code or ACSL.",
            "get_wp_goals",
        ),
        "unsupported_predicate" | "incomplete_behavior_partition" => (
            "specification_wrong",
            "The ACSL shape is likely wrong for this proof obligation; correct the unsupported predicate or behavior split.",
            "get_wp_goals",
        ),
        _ => (
            "specification_too_weak",
            "The ACSL facts visible to WP are likely too weak for this proof obligation.",
            "get_wp_goals",
        ),
    };
    json!({
        "kind": kind,
        "plain_language": plain_language,
        "next_tool": next_tool,
        "runtime_check_suggestion": runtime_check_suggestion,
    })
}

fn wp_failure_kind(category: &str, triage_kind: &str) -> &'static str {
    match triage_kind {
        "prover_timeout" => "prover_timeout",
        "mcp_server_timeout" => "mcp_timeout",
        "rejected_task" => "request_rejected",
        "cancelled_task" => "request_cancelled",
        "status_propagation_delay" => "status_pending",
        _ => match category {
            "timeout" => "prover_timeout",
            "internal_error" => "frama_c_internal",
            "missing_prover" => "missing_prover",
            "missing_why3_config" => "missing_why3_config",
            "request_rejected" => "request_rejected",
            _ => "proof_obligation",
        },
    }
}

fn runtime_check_suggestion(category: &str, goal_kind: &str) -> serde_json::Value {
    if !runtime_checkable_claim(category, goal_kind) {
        return json!(null);
    }
    json!({
        "kind": "external_manual_e_acsl",
        "reason": "WP did not prove this claim; an external E-ACSL run may gather executed-path evidence about code, specification, or prover-strength issues.",
        "availability": {
            "tool": "self_check",
            "field": "capabilities.e_acsl.available",
        },
        "manual_tools": super::E_ACSL_WRAPPERS,
        "coverage_warning": crate::mcp::wpout::runtime_check_coverage_warning(),
    })
}

fn runtime_checkable_claim(category: &str, goal_kind: &str) -> bool {
    matches!(
        category,
        "missing_requires"
            | "callee_requires_too_strict"
            | "weak_ensures"
            | "weak_loop_invariant"
            | "rte"
    ) || goal_kind == "user_assert"
        || goal_kind.starts_with("rte_")
}

fn text_has_word(text: &str, word: &str) -> bool {
    text.split(|ch: char| !ch.is_ascii_alphanumeric())
        .any(|part| part == word)
}

fn proofread_severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

/// Stop advising a retry the run already performed.
///
/// A timeout finding says to retry at a higher prover timeout, which is the
/// right advice until the same call has done it. With "retry_unproved" the run
/// re-proves every timed-out goal at double the timeout and reports what
/// flipped; when nothing does, the advice sends a reader back around a loop
/// whose result is already in the payload. Measured on a run over six
/// uncontracted functions: eighteen goals timed out, eighteen were retried,
/// none flipped, and all eighteen findings still asked for a longer timeout.
///
/// Only the goals this run actually retried are rewritten, so a report built
/// without "retry_unproved" keeps its original advice.
pub fn proofread_drop_stale_retry_advice(
    report: &mut serde_json::Value,
    timeout_retry: &serde_json::Value,
) {
    let attempted = timeout_retry
        .get("attempted")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    let nothing_flipped = timeout_retry
        .get("flipped")
        .and_then(|value| value.as_array())
        .is_some_and(|flipped| flipped.is_empty());
    if !attempted || !nothing_flipped {
        return;
    }

    let Some(findings) = report
        .get_mut("findings")
        .and_then(|findings| findings.as_array_mut())
    else {
        return;
    };
    let mut rewritten = false;
    for finding in findings.iter_mut() {
        if finding.get("category").and_then(|value| value.as_str()) != Some("timeout") {
            continue;
        }
        let Some(object) = finding.as_object_mut() else {
            continue;
        };
        object.insert(
            "suggested_fix".to_string(),
            json!(
                "This run already retried the goal at double the prover \
                 timeout and it did not flip, so time is not what it is short \
                 of. Read the VC, or supply the contract the obligation needs."
            ),
        );
        if let Some(evidence) = object
            .get_mut("evidence")
            .and_then(|value| value.as_array_mut())
        {
            evidence.push(json!({
                "field": "timeout_retry",
                "value": "retried at double the timeout, still unproved",
            }));
        }
        rewritten = true;
    }
    if !rewritten {
        return;
    }

    // The markdown is rendered once when the report is built, so it carries the
    // advice that was just replaced.
    let markdown = report
        .get("findings")
        .and_then(|findings| findings.as_array())
        .map(|findings| findings_markdown(findings))
        .unwrap_or_default();
    if let Some(object) = report.as_object_mut() {
        object.insert("markdown".to_string(), json!(markdown));
    }
}

pub fn proofread_report(findings: Vec<serde_json::Value>) -> serde_json::Value {
    proofread_report_with_basis(findings, "wp_goal_metadata_only")
}

pub fn proofread_report_with_basis(
    mut findings: Vec<serde_json::Value>,
    basis: &str,
) -> serde_json::Value {
    findings.sort_by(|a, b| {
        let a_severity = a
            .get("severity")
            .and_then(|value| value.as_str())
            .unwrap_or("info");
        let b_severity = b
            .get("severity")
            .and_then(|value| value.as_str())
            .unwrap_or("info");
        proofread_severity_rank(b_severity)
            .cmp(&proofread_severity_rank(a_severity))
            .then_with(|| {
                a.get("file")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .cmp(b.get("file").and_then(|value| value.as_str()).unwrap_or(""))
            })
            .then_with(|| {
                a.get("line")
                    .and_then(|value| value.as_u64())
                    .unwrap_or(u64::MAX)
                    .cmp(
                        &b.get("line")
                            .and_then(|value| value.as_u64())
                            .unwrap_or(u64::MAX),
                    )
            })
            .then_with(|| {
                a.get("column")
                    .and_then(|value| value.as_u64())
                    .unwrap_or(u64::MAX)
                    .cmp(
                        &b.get("column")
                            .and_then(|value| value.as_u64())
                            .unwrap_or(u64::MAX),
                    )
            })
    });

    // One row per identity. The findings arrive from several passes over the
    // same goal array, so a goal that fails once is reported once per pass:
    // measured, a six-function run returned twenty-five findings covering ten
    // distinct facts, with one goal id repeated four times. Deduplicating after
    // the sort keeps the copy that sorted first, which is the one carrying the
    // higher severity and the better location, since an absent file sorts as
    // "unknown" and an absent line sorts last. A finding with no id is left
    // alone rather than collapsed with every other id-less row.
    let mut seen_ids = std::collections::HashSet::new();
    findings.retain(
        |finding| match finding.get("id").and_then(|value| value.as_str()) {
            Some(id) => seen_ids.insert(id.to_string()),
            None => true,
        },
    );

    let top = findings.first();
    let markdown = findings_markdown(&findings);
    json!({
        "summary": {
            "finding_count": findings.len(),
            "max_severity": top.and_then(|finding| finding.get("severity")).cloned().unwrap_or_else(|| json!("info")),
            "most_severe_finding_id": top.and_then(|finding| finding.get("id")).cloned().unwrap_or_else(|| json!(null)),
        },
        "basis": basis,
        "findings": findings,
        "markdown": markdown,
    })
}

/// Findings of one category a response carries before it says "and N more".
pub const PROOFREAD_PER_CATEGORY_CAP: usize = 10;

/// The report as it goes out in a run_wp response: at most
/// PROOFREAD_PER_CATEGORY_CAP findings of each category, the rest counted.
///
/// A run over a few hundred goals that all fail the same way (measured: 630
/// goals, 196 unproved, 221 findings, 296 KB of proofread_report) returned a
/// response over the client's tool-result limit, so the caller got neither the
/// failure nor the counts. The findings are sorted most severe first, so
/// keeping the head of each category keeps the worst of it; the summary still
/// counts every finding, and "findings_by_category" and "findings_omitted" say
/// what was left out.
pub fn cap_proofread_report(mut report: serde_json::Value, per_category: usize) -> serde_json::Value {
    let Some(findings) = report.get("findings").and_then(|value| value.as_array()) else {
        return report;
    };
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    let mut kept = Vec::new();
    for finding in findings {
        let category = finding.get("category").and_then(|value| value.as_str()).unwrap_or("unknown");
        let seen = counts.entry(category).or_insert(0);
        *seen += 1;
        if *seen <= per_category {
            kept.push(finding.clone());
        }
    }
    let omitted = findings.len() - kept.len();
    if omitted == 0 {
        return report;
    }
    let mut markdown = findings_markdown(&kept);
    markdown.push_str(&format!(
        "\n- {omitted} more findings omitted (at most {per_category} per category shown)"
    ));
    let counts = json!(counts);
    if let Some(object) = report.as_object_mut() {
        object.insert("findings".to_string(), json!(kept));
        object.insert("findings_omitted".to_string(), json!(omitted));
        object.insert("findings_by_category".to_string(), counts);
        object.insert("markdown".to_string(), json!(markdown));
    }
    report
}

/// One classified WP failure, as the classifier above decided it.
///
/// Seven of these are string slices, so as a flat argument list any two could
/// be transposed and still compile, yielding a finding whose category names
/// its confidence. They are all decided in one place, so they travel together.
struct WpFailure<'a> {
    function: Option<&'a str>,
    category: &'a str,
    confidence: &'a str,
    reason: &'a str,
    evidence: &'a [serde_json::Value],
    goal_kind: &'a str,
    raw_status: &'a str,
    normalized_status: &'a str,
}

fn proofread_finding_from_wp_failure(
    goal: &serde_json::Value,
    failure: WpFailure<'_>,
) -> serde_json::Value {
    let WpFailure {
        function,
        category,
        confidence,
        reason,
        evidence,
        goal_kind,
        raw_status,
        normalized_status,
    } = failure;
    let loc = goal
        .get("source_location")
        .or_else(|| goal.get("source"))
        .or_else(|| goal.get("loc"));
    let file = loc
        .and_then(|loc| loc.get("file").or_else(|| loc.get("base")))
        .and_then(|value| value.as_str())
        .unwrap_or("unknown");
    let line = loc
        .and_then(|loc| loc.get("line"))
        .and_then(|value| value.as_u64());
    let column = loc
        .and_then(|loc| loc.get("column").or_else(|| loc.get("col")))
        .and_then(|value| value.as_u64());
    let trigger = goal
        .get("name")
        .or_else(|| goal.get("stable_goal_id"))
        .or_else(|| goal.get("property"))
        .or_else(|| goal.get("property_marker"))
        .and_then(|value| value.as_str())
        .unwrap_or("wp_goal");
    let severity = match confidence {
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "info",
    };
    let stable_id = goal
        .get("stable_goal_id")
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| stable_goal_id_for(goal, goal_kind, function));

    // The goal's own owner first, the run's target only as a fallback. A run
    // scoped to several functions sees every one of their goals, and WP often
    // reports an obligation with no source location at all, so the function
    // name is the only field left that points a reader at the code. Reading it
    // from the run target instead left findings rendering as "unknown:?" with
    // an empty function, which names nothing.
    let owner = goal_owner_name(goal).or(function).unwrap_or("");
    json!({
        "id": format!("wp_failure:{stable_id}:{category}"),
        "severity": severity,
        "category": category,
        "confidence": confidence,
        "file": file,
        "line": line,
        "column": column,
        "function": owner,
        "clause_or_goal_kind": goal_kind,
        "trigger": trigger,
        "current_behavior": format!("WP status is {raw_status} (normalized: {normalized_status})."),
        "why_problem": proofread_why_problem(category, goal_kind),
        "suggested_fix": reason,
        "evidence": evidence,
    })
}

/// The classification's per-goal half, and the key naming the half it shares
/// with every other goal of its kind.
///
/// Two different duplications live in a classification and only one of them is
/// across goals. Within a single goal, "runtime_check_suggestion" appears
/// three times: standalone, nested inside "next_action", and again inside
/// "semantic_verdict". Across goals, the rendered "proofread_report" and the
/// E-ACSL advice are byte-identical for everything sharing a category and goal
/// kind. Measured on one function whose goals were legitimately all unproved,
/// the two together came to 106 KB across 21 goals, against 1.7 KB of the
/// fields a caller triages from.
///
/// What stays on the goal is what varies with it or what a caller reads per
/// goal: the verdict fields, its own evidence, "next_action" (whose reason
/// carries this goal's file and line) and "wp_timeout_triage". The
/// stdio suite asserts the last two per goal, which is the contract and not an
/// accident.
pub fn split_goal_classification(
    classification: &serde_json::Value,
) -> (serde_json::Value, String, serde_json::Value) {
    let get = |key: &str| {
        classification
            .get(key)
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    };
    let category = classification
        .get("category")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let goal_kind = classification
        .get("goal_kind")
        .and_then(|value| value.as_str())
        .unwrap_or("");

    // Keyed on both, because the advice differs on each: a timed-out rte
    // obligation and a timed-out postcondition share a category and are told
    // different things.
    let key = format!("{category}:{goal_kind}");

    // The nested copy inside next_action goes; the standalone one is hoisted.
    // Dropping it here is what makes the per-goal half small, and it is the
    // same object either way.
    let mut next_action = get("next_action");
    if let Some(obj) = next_action.as_object_mut() {
        obj.remove("runtime_check_suggestion");
    }

    let per_goal = json!({
        "category": get("category"),
        "failure_kind": get("failure_kind"),
        "confidence": get("confidence"),
        "status": get("status"),
        "normalized_status": get("normalized_status"),
        "goal_kind": get("goal_kind"),
        "evidence": get("evidence"),
        "next_action": next_action,
        "wp_timeout_triage": get("wp_timeout_triage"),
        "advice_key": key.clone(),
    });

    let advice = json!({
        "category": get("category"),
        "goal_kind": get("goal_kind"),
        "why_problem": proofread_why_problem(category, goal_kind),
        "suggested_fix": classification
            .get("proofread_report")
            .and_then(|report| report.get("findings"))
            .and_then(|findings| findings.get(0))
            .and_then(|finding| finding.get("suggested_fix"))
            .cloned()
            .unwrap_or(serde_json::Value::Null),
        "runtime_check_suggestion": get("runtime_check_suggestion"),
        "semantic_verdict": get("semantic_verdict"),
    });

    (per_goal, key, advice)
}

/// One goal's classification with its own advice attached rather than shared.
///
/// The goal-list path hoists each advice onto the first goal of its key,
/// because a caller reads that array whole and can follow advice_key to a
/// sibling. A goal handed over on its own has no sibling to follow the key to,
/// so it carries the block itself. Both single-goal paths call this, so the two
/// cannot drift into answering with different shapes.
pub fn goal_classification_with_own_advice(
    goal: &serde_json::Value,
    function: Option<&str>,
) -> serde_json::Value {
    let (mut per_goal, _key, advice) =
        split_goal_classification(&classify_wp_failure_from_goal(goal, function));
    if let Some(object) = per_goal.as_object_mut() {
        object.insert("advice".to_string(), advice);
    }
    per_goal
}

fn proofread_why_problem(category: &str, goal_kind: &str) -> &'static str {
    match category {
        "rte" => {
            "The runtime-error obligation is still open. When the goal carries a \
             predicate, that names which check it is; when it carries none, \
             context {want: [\"rte_obligations\"]} is where to look."
        }
        "timeout" => "The prover timed out before proving this obligation.",
        "internal_error" => "Frama-C or WP reported an internal failure for this obligation.",
        "unsupported_predicate" => "The proof uses logic that WP could not handle.",
        "callee_requires_too_strict" => "The caller has not established the callee precondition.",
        "callee_contract_too_weak" => {
            "The callee contract does not expose enough postcondition information."
        }
        "incomplete_behavior_partition" => "WP reported an open behavior partition obligation.",
        "weak_loop_assigns" => "The loop frame does not cover the writes WP must reason about.",
        "weak_loop_variant" => "The loop termination variant is still unproved.",
        "termination_unproved" => "The function's termination obligation is still unproved.",
        "weak_loop_invariant" => {
            "The loop invariant does not establish or preserve the needed property."
        }
        "bad_assigns" => "The assigns frame does not match the writes WP observes.",
        "weak_ensures" => "The postcondition is still unproved for this function.",
        "missing_requires" => "The precondition is too weak for this proof obligation.",
        _ if goal_kind.starts_with("rte_") => "The runtime-error obligation is still open.",
        _ => "WP did not prove this obligation.",
    }
}

/// One string field of a finding, or the fallback when it is absent or is not
/// a string. A finding is a plug-in payload rather than a typed struct, so
/// every reader of one wants this and they must agree on what a missing field
/// reads as.
fn finding_str<'a>(finding: &'a serde_json::Value, key: &str, fallback: &'a str) -> &'a str {
    finding
        .get(key)
        .and_then(|value| value.as_str())
        .unwrap_or(fallback)
}

/// A finding's line, rendered for text output. A finding without one still
/// prints, because dropping the file:line prefix would be worse than saying
/// the line is unknown.
fn finding_line(finding: &serde_json::Value) -> String {
    finding
        .get("line")
        .and_then(|value| value.as_u64())
        .map_or_else(|| "?".to_string(), |line| line.to_string())
}

fn findings_markdown(findings: &[serde_json::Value]) -> String {
    findings.iter().map(proofread_finding_markdown).collect::<Vec<_>>().join("\n")
}

fn proofread_finding_markdown(finding: &serde_json::Value) -> String {
    let severity = finding_str(finding, "severity", "info");
    let file = finding_str(finding, "file", "unknown");
    let line = finding_line(finding);
    let function = finding_str(finding, "function", "");
    let kind = finding_str(finding, "clause_or_goal_kind", "wp_goal");
    let why = finding_str(finding, "why_problem", "WP did not prove this obligation.");
    let fix = finding_str(finding, "suggested_fix", "Inspect the proof obligation.");
    format!("- {severity} {file}:{line} {function} {kind}: {why} Suggested fix: {fix}")
}

fn proofread_finding_ref(finding: &serde_json::Value) -> serde_json::Value {
    json!({
        "id": finding.get("id").cloned().unwrap_or_else(|| json!(null)),
        "severity": finding.get("severity").cloned().unwrap_or_else(|| json!(null)),
        "category": finding.get("category").cloned().unwrap_or_else(|| json!(null)),
        "file": finding.get("file").cloned().unwrap_or_else(|| json!(null)),
        "line": finding.get("line").cloned().unwrap_or_else(|| json!(null)),
    })
}

fn proofread_action_reason(finding: &serde_json::Value, fallback: &str) -> String {
    let file = finding_str(finding, "file", "unknown");
    let line = finding_line(finding);
    let fix = finding_str(finding, "suggested_fix", fallback);
    format!("{file}:{line}: {fix}")
}

fn normalize_stable_goal_text(value: Option<&serde_json::Value>) -> String {
    match value {
        Some(serde_json::Value::String(text)) => {
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        Some(value) => value.to_string(),
        None => String::new(),
    }
}

pub fn stable_goal_source_key(goal: &serde_json::Value) -> String {
    let location = goal
        .get("source_location")
        .or_else(|| goal.get("source"))
        .or_else(|| goal.get("loc"));
    let file = location
        .and_then(|loc| loc.get("file").or_else(|| loc.get("base")))
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let line = location
        .and_then(|loc| loc.get("line"))
        .and_then(|value| value.as_u64())
        .map(|line| line.to_string())
        .unwrap_or_default();
    let col = location
        .and_then(|loc| loc.get("col"))
        .and_then(|value| value.as_u64())
        .map(|col| col.to_string())
        .unwrap_or_default();
    [file, line.as_str(), col.as_str()].join(":")
}

// Only the `_partN` tail of a wpo id, which is what tells the halves of a split
// `assigns` obligation apart when they share a scope, kind, location and
// predicate. The rest of the id must stay out of the digest: WP appends a
// per-session counter to the clause stem on every reload, so
// `bsearch_tut_assigns_part3` becomes `bsearch_tut_assigns_3_part3` while the
// source is unchanged. The `_partN` tail survives that renumbering.
fn stable_goal_part_key(goal: &serde_json::Value) -> String {
    let wpo = goal
        .get("wpo_id")
        .or_else(|| goal.get("wpo"))
        .and_then(|value| value.as_str())
        .unwrap_or("");

    // The digit check keeps a function named `parse_partition` from donating a
    // tail that WP never generated.
    match wpo.rsplit_once("_part") {
        Some((_, digits)) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            format!("_part{digits}")
        }
        _ => String::new(),
    }
}

// The goal name carries the sub-kind WP proves separately for one clause, for
// example `Invariant (established)` against `Invariant (preserved)`. Those two
// agree on location and predicate, and unlike the wpo id the name carries no
// reload counter.
fn stable_goal_name_key(goal: &serde_json::Value) -> String {
    normalize_stable_goal_text(goal.get("name"))
}

fn stable_goal_predicate_key(goal: &serde_json::Value) -> String {
    normalize_stable_goal_text(
        goal.get("predicate")
            .or_else(|| goal.get("descr"))
            .or_else(|| goal.get("goal"))
            .or_else(|| goal.get("name")),
    )
}

fn stable_goal_id_for(
    goal: &serde_json::Value,
    goal_kind: &str,
    stable_scope: Option<&str>,
) -> String {
    if let Some(label) = goal.get("hash_label").and_then(|value| value.as_str()) {
        return label.to_string();
    }

    // A caller that passes no scope (check does not) gets the goal's own, which
    // is why goal_scope_key keeps a marker rather than rejecting one.
    let scope = stable_scope.unwrap_or_else(|| goal_scope_key(goal));
    let payload = json!({
        "scope": scope,
        "goal_kind": goal_kind,
        "source_location": stable_goal_source_key(goal),
        "predicate": stable_goal_predicate_key(goal),
        "name": stable_goal_name_key(goal),
        "part": stable_goal_part_key(goal),
    });

    // Sixteen characters, which is the first eight bytes: the same id the
    // eight-way format string produced before this shared a helper.
    format!("sg_{}", &sha256_hex(payload.to_string().as_bytes())[..16])
}

/// The raw scope string a goal hashes under.
///
/// "fct" before "scope", because "scope" and "function_marker" are "#F<vid>"
/// markers that Frama-C reallocates on every reload. A caller that passes no
/// function name would otherwise get a different id for the same goal after a
/// reload in the same session, while two fresh processes agreed and hid it.
/// Markers are kept here rather than rejected: this answer is a hash input, so
/// a reallocated marker is better than an empty key.
pub fn goal_scope_key(goal: &serde_json::Value) -> &str {
    goal.get("fct")
        .or_else(|| goal.get("scope"))
        .or_else(|| goal.get("function_marker"))
        .and_then(|value| value.as_str())
        .unwrap_or("")
}

/// The function a goal belongs to, when the goal names one a reader can use.
///
/// The same three fields as goal_scope_key and the opposite decision about
/// markers: a finding whose function field says "#F24" points at less than the
/// run target does, and the marker is reallocated on the next reload anyway.
/// Both rules used to be spelled out at each of the four call sites, which is
/// how "is a marker an owner" came to be answered differently at each.
pub fn goal_owner_name(goal: &serde_json::Value) -> Option<&str> {
    let owner = goal_scope_key(goal);
    (!owner.is_empty() && !owner.starts_with('#')).then_some(owner)
}

/// Whether WP replayed this goal's verdict from its cache instead of proving
/// it in this run, or None when nothing said.
///
/// The field is written by apply_cache_provenance from the plug-in's
/// getGoalCacheStats, which reads the cached flag of the result WP's own
/// VCS.best selects. It was read off the word "(Cached)" in the free-form
/// stats summary until 2026-09-16, and that was wrong in the mode nearly every
/// call runs in: Stats.pp_stats prints it for every cacheable goal whenever the
/// cache mode is updating, hit or miss, so a freshly computed proof reported as
/// replayed. Measured on 42 goals of tutorial/verker-string.c: the flag is set
/// for none on a cold cache and for the 18 prover-discharged goals on a warm
/// one.
///
/// None means unknown, not false: a plug-in too old to answer, a request that
/// failed, or a goal it did not know. A caller must not count it as either.
pub fn goal_is_from_cache(goal: &serde_json::Value) -> Option<bool> {
    // The field and nothing else. There is deliberately no second source to
    // fall back to: the only other reading available was the "(Cached)" word in
    // the stats summary, and that word answers a different question, so a
    // fallback would turn "the plug-in did not say" into a confident wrong
    // answer rather than into None. A goal that never passed through
    // apply_cache_provenance carries no field, and unknown is the honest
    // reading of that.
    goal.get("from_cache")?.as_bool()
}

/// Set each goal's from_cache from the plug-in's answer, or null.
///
/// Called after every goal fetch, with the rows getGoalCacheStats returned.
/// A goal the plug-in did not answer for gets null rather than no field, so a
/// consumer reads "unknown" rather than falling back to a guess.
pub fn apply_cache_provenance(goals: &mut [serde_json::Value], stats: &serde_json::Value) {
    // The plug-in request is a signature request, so its named outputs arrive
    // under "result"; a bare object is accepted too, which is what a unit test
    // passes.
    let stats = stats.get("result").unwrap_or(stats);
    let rows = stats.get("goals").and_then(serde_json::Value::as_array);

    // Indexed once rather than scanned per goal. The plug-in answers with one
    // row per goal asked about, so a scan made this quadratic in the goal count
    // on every fetch, and a whole-project run reaches a few thousand.
    let by_wpo: std::collections::HashMap<&str, &serde_json::Value> = rows
        .into_iter()
        .flatten()
        .filter_map(|row| Some((row.get("wpo")?.as_str()?, row)))
        .collect();
    for goal in goals.iter_mut() {
        let answer = goal
            .get("wpo")
            .and_then(serde_json::Value::as_str)
            .and_then(|wpo| by_wpo.get(wpo))
            .and_then(|row| row.get("best_result_cached").cloned());
        if let Some(obj) = goal.as_object_mut() {
            obj.insert(
                "from_cache".to_string(),
                answer.unwrap_or(serde_json::Value::Null),
            );
        }
    }
}

pub fn enrich_goal_stable_id(
    goal: &mut serde_json::Value,
    goal_kind: &str,
    stable_scope: Option<&str>,
) {
    let stable_goal_id = stable_goal_id_for(goal, goal_kind, stable_scope);

    // No from_cache here. It used to be projected out of the stats summary at
    // this point, and that reading was wrong; apply_cache_provenance writes the
    // field now, from the plug-in, on every goal fetch. Enriching it here too
    // would give a goal two answers whose disagreement nothing could resolve.
    if let Some(obj) = goal.as_object_mut() {
        obj.entry("stable_goal_id".to_string())
            .or_insert_with(|| serde_json::Value::String(stable_goal_id));
        if let Some(name) = obj.get("name").cloned() {
            obj.entry("frama_c_goal_name".to_string()).or_insert(name);
        }
    }
}

/// Above this, a wall-clock prover budget measures the machine rather than the
/// goal. One runnable thread per CPU is the point where that starts, not the
/// point where the host is merely busy.
pub const HOST_SATURATED_LOAD_PER_CPU: f64 = 1.0;

/// The host's load, as the timeout verdict needs it.
///
/// An enum rather than an Option<f64> beside a category string. The verdict is
/// a match on the category, and matching a string needs a catch-all arm, so a
/// renamed spelling would fall through it and leave the run confident. That is
/// the direction this whole function exists to withhold, and it is the same
/// argument RunMeasurement makes for keeping its predicate a method rather than
/// a key routed out through JSON and back.
///
/// Normalized once, here. Three places used to refuse non-finite and negative
/// readings, and because the last of them decided the verdict, every one of
/// them had to be trusted for the refusal to hold.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HostLoad {
    /// Nothing to read: getloadavg or sysconf refused.
    Unavailable,

    /// A reading arrived and is not a usable number. Kept apart from
    /// Unavailable so a machine whose load average is broken is not filed as
    /// one that was never asked.
    Unreadable,

    /// Runnable threads per CPU.
    Load(f64),
}

impl HostLoad {
    pub fn from_reading(load_per_cpu: Option<f64>) -> Self {
        match load_per_cpu {
            None => Self::Unavailable,
            Some(load) if !load.is_finite() || load < 0.0 => Self::Unreadable,
            Some(load) => Self::Load(load),
        }
    }

    /// The spelling that reaches a payload, and never the reading itself.
    ///
    /// run_wp hashes the timeout triage into the proof receipt, so a
    /// continuous environment-dependent float in there would give two
    /// byte-identical runs on the same machine different receipt digests. That
    /// is the one property a receipt exists to carry, and rounding does not
    /// save it: 0.42 and 0.55 differ however few decimals they are printed to.
    /// A category moves only when the verdict moves. The reading is reported
    /// beside the response through per_cpu, where nothing hashes it.
    pub fn category(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Unreadable => "unreadable",
            Self::Load(load) if load > HOST_SATURATED_LOAD_PER_CPU => "saturated",
            Self::Load(_) => "quiet",
        }
    }

    /// The reading, for the response block the receipt does not cover.
    pub fn per_cpu(self) -> Option<f64> {
        match self {
            Self::Load(load) => Some(load),
            Self::Unavailable | Self::Unreadable => None,
        }
    }

    /// Why this reading leaves the host standing as a possible cause, or None
    /// where it rules the host out.
    fn timeout_caveat(self) -> Option<&'static str> {
        match self {
            Self::Load(load) if load > HOST_SATURATED_LOAD_PER_CPU => Some(
                "Goals reached the prover budget on an oversubscribed host, where a wall-clock budget expires whatever a goal's difficulty. This run says nothing about whether they are provable. Re-run on an idle machine before drawing any conclusion; retry_unproved only grinds twice as long.",
            ),
            Self::Load(_) => None,
            Self::Unavailable | Self::Unreadable => Some(
                "Goals reached the prover budget, and host load could not be read, so an oversubscribed machine cannot be ruled out as the cause. Treat this as unclassified rather than as evidence the goals are unprovable; re-run where the load is readable.",
            ),
        }
    }
}

/// Host load average over the last minute, divided by the host CPU count.
///
/// A prover budget is wall clock, so on an oversubscribed host every goal
/// grinds to it whatever its difficulty, and a timeout stops saying anything
/// about the goal. Nothing else in this file can see that, which is how a run
/// made while another job saturated the machine gets reported as evidence
/// about the code.
///
/// A coarse indicator, and deliberately so. The figure is a one-minute average,
/// it counts uninterruptible sleep as well as runnable work, and it cannot tell
/// load this server caused from load it merely suffered. It is used only to
/// withhold a confident verdict, never to assert one.
///
/// Sample it before scheduling any proof, never after. A timeout-heavy WP run
/// at WP's own parallelism drives the one-minute average toward one runnable
/// thread per CPU by itself, and the stdio suite runs many servers at once by
/// design, so a reading taken during response assembly is mostly this server's
/// own provers. Read afterwards, the saturation branch fires on load this run
/// created and withdraws confidence from the timeouts it was asked to explain.
///
/// Unavailable is reported as unknown rather than guessed at: an absent number
/// must not read as a quiet machine.
pub fn host_load() -> HostLoad {
    // The load average is host-wide, whereas `available_parallelism` honors a
    // container's CPU quota. Pair the former with the host's online CPUs so a
    // one-CPU container on an otherwise idle many-core host is not "saturated".
    let cpus = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if cpus <= 0 {
        return HostLoad::Unavailable;
    }

    // getloadavg rather than reading /proc or spawning sysctl: it is in libc on
    // both platforms this runs on, so there is no subprocess to block a Tokio
    // worker, no PATH to resolve, and no output format to parse.
    let mut avg = [0.0f64; 1];

    // Safety: getloadavg writes at most nelem doubles, and the buffer holds
    // exactly that many.
    if unsafe { libc::getloadavg(avg.as_mut_ptr(), 1) } != 1 {
        return HostLoad::Unavailable;
    }

    // from_reading refuses a non-finite or negative figure, so this hands over
    // the raw quotient rather than screening it first. One screen, one place.
    HostLoad::from_reading(Some(avg[0] / cpus as f64))
}

/// How much of this run's evidence was measured here rather than replayed.
///
/// WP's cache defaults to Update, so it stores and replays timeout verdicts as
/// readily as valid ones. A run whose only failing goal came back from the
/// cache attempted nothing and can look identical to one that did, down to the
/// receipt digest. The counts below are what makes that visible without
/// reading the goal array.
pub struct RunMeasurement {
    pub goals: usize,
    pub replayed: usize,

    /// Goals whose provenance the plug-in did not report.
    ///
    /// A third bucket rather than a rounding of the other two. from_cache is
    /// three-valued, and reading it as "replayed or not" put every unknown in
    /// the not-replayed half, which reads as "this run computed it" and is the
    /// flattering direction. coverage.rs already counts it this way and says
    /// so; this counter is the same reading for the same field, so replayed
    /// plus this can be short of goals rather than one half absorbing the
    /// doubt.
    pub replayed_unknown: usize,
    pub unproved: usize,
    pub unproved_replayed: usize,

    /// Of the goals sitting at a prover timeout, how many, and how many of
    /// those were replayed. Counted apart from the unproved pair because the
    /// timeout verdict is about these and only these.
    pub timed_out: usize,
    pub timed_out_replayed: usize,
}

impl RunMeasurement {
    /// Whether this run attempted none of the timeouts it is about to explain.
    ///
    /// Scoped to the timed-out goals rather than to every unproved one, because
    /// the input is the whole fetchGoals table: it carries goals from functions
    /// proved earlier in the session and goals left at NORESULT by -wp-prop,
    /// which are unproved and not cached. One of those made
    /// unproved_replayed != unproved and kept the verdict confident even where
    /// every timed-out goal had been replayed, which is the single case this
    /// predicate exists to catch.
    ///
    /// The one a reader has to act on, and the reason this is a method on a
    /// struct rather than a key in a map: the triage reads it in the same
    /// module that computes it, and routing a bool out through JSON and back
    /// made a typo in either spelling mean "not replayed", which is the
    /// confident direction.
    pub fn every_timed_out_goal_was_replayed(&self) -> bool {
        self.timed_out > 0 && self.timed_out_replayed == self.timed_out
    }

    /// Every counter, for the response block a caller reads. The verdict does
    /// not travel through here: it goes into the triage as one bool, so the
    /// object is not serialized into two places in the same payload.
    pub fn to_json(&self) -> serde_json::Value {
        json!({
            "goals": self.goals,
            "replayed": self.replayed,
            "replayed_unknown": self.replayed_unknown,
            "unproved": self.unproved,
            "unproved_replayed": self.unproved_replayed,
            "timed_out": self.timed_out,
            "timed_out_replayed": self.timed_out_replayed,
            "every_timed_out_goal_was_replayed": self.every_timed_out_goal_was_replayed(),
        })
    }
}

pub fn run_measurement(goals: &[serde_json::Value]) -> RunMeasurement {
    let mut measured = RunMeasurement {
        goals: goals.len(),
        replayed: 0,
        replayed_unknown: 0,
        unproved: 0,
        unproved_replayed: 0,
        timed_out: 0,
        timed_out_replayed: 0,
    };
    for goal in goals {
        // The module that owns "is this goal proved" answers it. Spelling the
        // test here was how the two callers of its sibling drifted apart.
        let unproved = !crate::mcp::status::own_status_is_proved(goal);

        // The goal's own verdict, like the line above it. Reading the
        // consolidated one asked what the property it hangs off decided, which
        // answers "valid" for a timed-out goal under a property that
        // consolidated valid, and that is the goal this predicate exists to
        // count. own_status also covers a row straight off the wire, which
        // carries "status" alone.
        let timed_out = crate::mcp::status::own_status_is_timeout(goal);
        let provenance = goal_is_from_cache(goal);
        let cached = provenance == Some(true);
        measured.replayed += usize::from(cached);
        measured.replayed_unknown += usize::from(provenance.is_none());
        measured.unproved += usize::from(unproved);
        measured.unproved_replayed += usize::from(unproved && cached);
        measured.timed_out += usize::from(timed_out);
        measured.timed_out_replayed += usize::from(timed_out && cached);
    }
    measured
}

pub fn wp_timeout_triage(
    kind: &str,
    retry_with_higher_prover_timeout: bool,
    confidence: &str,
    reason: &str,
    evidence: serde_json::Value,
) -> serde_json::Value {
    json!({
        "kind": kind,
        "retry_with_higher_prover_timeout": retry_with_higher_prover_timeout,
        "confidence": confidence,
        "reason": reason,
        "evidence": evidence,
    })
}

pub fn wp_timeout_triage_none() -> serde_json::Value {
    wp_timeout_triage(
        "none",
        false,
        "high",
        "No timeout, cancellation, rejection, or delayed WP status evidence was found.",
        json!([]),
    )
}

/// Why a goal this run replayed cannot carry a confident verdict.
///
/// A cached verdict was not attempted here, so nothing this run did explains
/// it: not the goal's difficulty, not the prover budget, not the machine. Every
/// verdict in this module rests on the run having measured what it reports, and
/// this is the one input that makes that false for a single goal.
///
/// Stated once because it was stated in one place and contradicted in two:
/// prover_timeout_triage withdrew confidence for a replayed run while
/// wp_timeout_triage_from_goal answered "high, a higher prover timeout may
/// help" about the same goal.
pub const REPLAYED_GOAL_REASON: &str = "This goal's verdict came back from WP's cache rather than being attempted on this run, so \
     nothing here measured it. WP's cache defaults to Update and stores timeout verdicts too. \
     Re-run with cache: \"None\" before treating it as a property of the goal.";

/// The same fact about a whole run rather than about one goal.
///
/// Beside its sibling rather than inline at the one call site, because the
/// doc above claims the rule is stated once and that was not true while a
/// second wording of it sat a hundred lines away. Two constants, because the
/// scopes really do differ: one goal's verdict was replayed, or every timed-out
/// goal in the run was. Composing one from the other would save a sentence and
/// cost the reader the difference.
pub const REPLAYED_RUN_REASON: &str = "Every timed-out goal in this run came back from WP's cache rather than being attempted, so \
     this run measured nothing about them. WP's cache defaults to Update and stores timeout \
     verdicts too. Re-run with cache: \"None\" before drawing any conclusion.";

/// The triage for a goal this run replayed rather than attempted.
///
/// One call shape, two kinds. Written twice it was two five-argument literals
/// differing in one word, whose evidence arrays had to be kept identical by
/// hand.
fn replayed_goal_triage(kind: &str) -> serde_json::Value {
    wp_timeout_triage(
        kind,
        false,
        "low",
        REPLAYED_GOAL_REASON,
        json!([{"field": "from_cache", "value": true}]),
    )
}

pub fn wp_timeout_triage_from_goal(goal: &serde_json::Value) -> serde_json::Value {
    let normalized_status = crate::mcp::status::consolidated_status(goal).unwrap_or("unknown");
    let raw_status = crate::mcp::status::raw_status(goal).unwrap_or(normalized_status);
    if crate::mcp::status::status_is_timeout(normalized_status)
        || crate::mcp::status::status_is_timeout(raw_status)
    {
        return match goal_is_from_cache(goal) {
            Some(true) => replayed_goal_triage("prover_timeout"),
            None => wp_timeout_triage(
                "prover_timeout",
                false,
                "low",
                "WP reports a prover timeout, but cache provenance is unavailable; refresh the goal before changing the timeout.",
                json!([
                    {"field": "from_cache", "value": serde_json::Value::Null},
                    {"field": "normalized_status", "value": normalized_status},
                    {"field": "raw_status", "value": raw_status},
                ]),
            ),
            Some(false) => wp_timeout_triage(
                "prover_timeout",
                true,
                "high",
                "The WP goal itself reports a prover timeout; a higher prover timeout may help.",
                json!([
                    {"field": "normalized_status", "value": normalized_status},
                    {"field": "raw_status", "value": raw_status},
                ]),
            ),
        };
    }
    if matches!(normalized_status, "noresult" | "unknown")
        && matches!(
            crate::mcp::status::raw_status(goal),
            Some("NORESULT") | Some("Never_tried")
        )
    {
        return wp_timeout_triage(
            "status_propagation_delay",
            false,
            "medium",
            "WP has no final prover timeout status yet; refresh goals before changing timeout.",
            json!([
                {"field": "normalized_status", "value": normalized_status},
                {"field": "raw_status", "value": raw_status},
            ]),
        );
    }

    // A replayed goal that did not time out. The branches above already say
    // this for a replayed timeout; without this one, a cached prover_unknown
    // scored its confidence down to low and nothing in the payload said why,
    // which is the half of the rule that was still missing after the timeout
    // half was fixed.
    //
    // The kind stays "none", because it is what this field means and
    // wp_failure_kind maps it: there is no timeout evidence here, and what the
    // goal needs said is why its verdict is thin. Written into the reason
    // rather than appended to the classification's, because the reason on a
    // classification is per goal by design and a constant repeated per goal
    // belongs in neither half of the split.
    if goal_is_from_cache(goal) == Some(true) {
        return replayed_goal_triage("none");
    }
    wp_timeout_triage_none()
}

/// Goal-level timeout evidence, for the caller that has a proofread report.
///
/// `wp_timeout_triage_from_tasks` reads only the scheduler payload. After a
/// drain that payload is idle, so it fell through to `..._none()` and asserted
/// "No timeout ... evidence was found" at high confidence while goals sat at
/// status TIMEOUT. That contradiction is worse than silence: it tells a caller
/// looking at a red run that nothing timed out.
///
/// The task-level answer still wins when it has one, since a cancelled or
/// rejected task explains the whole run; the report is consulted only where the
/// payload is silent.
pub fn wp_timeout_triage_from_tasks_and_report(
    tasks: &serde_json::Value,
    report: Option<&serde_json::Value>,
    measurement: Option<&RunMeasurement>,
    host_load: HostLoad,
) -> serde_json::Value {
    let from_tasks = wp_timeout_triage_from_tasks(tasks);
    if from_tasks.get("kind").and_then(|k| k.as_str()) != Some("none") {
        return from_tasks;
    }
    let timed_out: Vec<&serde_json::Value> = report
        .and_then(|r| r.get("findings"))
        .and_then(|f| f.as_array())
        .map(|findings| {
            findings
                .iter()
                .filter(|f| f.get("category").and_then(|c| c.as_str()) == Some("timeout"))
                .collect()
        })
        .unwrap_or_default();
    if timed_out.is_empty() {
        return from_tasks;
    }
    let names: Vec<serde_json::Value> = timed_out
        .iter()
        .filter_map(|f| f.get("trigger").cloned())
        .collect();
    prover_timeout_triage(timed_out.len(), names, host_load, measurement)
}

/// The prover-timeout verdict, given a load reading rather than reading one.
///
/// Split from its caller so the load can be supplied: the interesting case is
/// a saturated host, which a test cannot produce by loading the machine it
/// runs on.
pub fn prover_timeout_triage(
    goals_at_timeout: usize,
    triggers: Vec<serde_json::Value>,
    host_load: HostLoad,
    measurement: Option<&RunMeasurement>,
) -> serde_json::Value {
    let all_replayed = measurement.is_some_and(RunMeasurement::every_timed_out_goal_was_replayed);

    let evidence = json!([
        {"field": "goals_at_timeout", "value": goals_at_timeout},
        {"field": "triggers", "value": triggers},

        // The predicate rather than the counts. The counts are reported beside
        // the response, and repeating the whole object here put two copies of
        // it in every payload; what the verdict below rests on is this bool.
        {"field": "every_timed_out_goal_was_replayed", "value": all_replayed},

        // Categorized, never the reading: this payload is hashed into the proof
        // receipt. See HostLoad::category.
        {"field": "host_load", "value": host_load.category()},
    ]);

    // High is the claim that this run measured everything its verdict rests on.
    // Each caveat below withdraws it for one thing the run did not measure, and
    // every one that applies is named: a run that both replayed its failures
    // and ran on a loaded host has two problems, and reporting only the first
    // sends the caller to re-run with cache "None" on the machine that will
    // grind to the budget again.
    let withdrawn: Vec<&str> = [
        all_replayed.then_some(REPLAYED_RUN_REASON),
        host_load.timeout_caveat(),
    ]
    .into_iter()
    .flatten()
    .collect();

    let (confidence, reason) = if withdrawn.is_empty() {
        (
            "high",
            "Goals reached the prover budget without a verdict. That does not mean they need more time: an unprovable goal grinds to the budget too. Use retry_unproved to see whether any flip at double the budget.".to_string(),
        )
    } else {
        ("low", withdrawn.join(" "))
    };

    wp_timeout_triage(
        "prover_timeout",

        // Deliberately false. A goal at TIMEOUT is as often unprovable in this
        // memory model as it is slow, and saying "raise the budget" here is the
        // advice that sends a caller round a loop that never terminates. See
        // classify_failure_reason for how to tell the two apart.
        false,
        confidence,
        &reason,
        evidence,
    )
}

pub fn wp_timeout_triage_from_tasks(tasks: &serde_json::Value) -> serde_json::Value {
    let text = tasks.to_string().to_ascii_lowercase();
    if text.contains("timeout") {
        return wp_timeout_triage(
            "mcp_server_timeout",
            false,
            "low",
            "The WP task payload mentions timeout, but no goal-level prover timeout was observed.",
            json!([{"field": "tasks", "value": tasks}]),
        );
    }
    if text.contains("killed") || text.contains("cancel") {
        return wp_timeout_triage(
            "cancelled_task",
            false,
            "medium",
            "The WP task was cancelled or killed; increasing prover timeout is not the direct fix.",
            json!([{"field": "tasks", "value": tasks}]),
        );
    }
    if text.contains("reject") {
        return wp_timeout_triage(
            "rejected_task",
            false,
            "medium",
            "Frama-C rejected a WP task request; inspect capabilities or request order.",
            json!([{"field": "tasks", "value": tasks}]),
        );
    }
    wp_timeout_triage_none()
}

/// Whether already-lowercased text reports Why3 giving up rather than judging.
///
/// One predicate for the two readers that see real diagnostic text: the WP
/// message stream, and the protocol-error classifier in error.rs, whose own
/// keyword list would otherwise file an abort reading "anomaly: Not_found" as
/// a missing Why3 configuration and send the caller to fix a toolchain that is
/// fine. Only those two ever hold text an abort was written into. A goal record
/// does not, which is why nothing in the per-goal classifier calls this: there
/// the status is the signal, and the FAILED branch of classify_failure_reason
/// is what reads it.
///
/// Callers lowercase before calling; the needles here are lowercase.
pub fn why3_aborted(text: &str) -> bool {
    text.contains("why3")
        && (text.contains("anomaly")
            || text.contains("invalid_argument")
            || text.contains("internal error")
            || text.contains("fatal error"))
}

/// What the WP message stream says about the backend rather than about the
/// code.
///
/// A goal record cannot carry this. When Why3 aborts, the goal is stamped
/// FAILED and nothing in it names the abort: the anomaly is reported on the
/// message stream instead, and every per-goal classifier downstream reads only
/// the goal. So three obligations that no prover ever answered come back as
/// three generic internal errors, and an agent reading them concludes the
/// annotation is unprovable. It concluded nothing of the kind; no prover ran.
///
/// The pointer-cast case is the one worth naming separately. This server
/// defaults to Typed+nocast so that a cast makes the relevant VC fail rather
/// than pass silently, but on Frama-C 33 with Why3 1.8 a cast reaching the
/// goal does not fail safely: it crashes the Why3 driver with
/// Invalid_argument("unbound variable in of_term"). The same annotation under
/// Typed+cast proves. So when the anomaly arrives alongside WP's own
/// "Cast with incompatible pointers types" warnings, the next step is the
/// model, not the ACSL, and not a bug report.
///
/// Null when the stream shows no anomaly. It reads a drained stream, so only a
/// tool that drains can compute it, and "check" is the one that both drains and
/// owns a verdict; run_wp leaves the stream for a later
/// context {want: ["messages"]} call rather than flushing it.
pub fn wp_backend_diagnosis(
    messages: &[serde_json::Value],
    model: Option<&str>,
) -> serde_json::Value {
    // The same text is already in "messages", so this field only has to be
    // enough to recognise the failure. WP reports the abort once per goal and
    // per prover, and a drain returns up to two thousand of them, so echoing
    // every one would double a payload that has a summary mode precisely to
    // stop that. The count below is the untruncated total.
    const ANOMALY_SAMPLE: usize = 5;

    let mut anomalies = Vec::new();
    let mut anomaly_count = 0usize;
    let mut cast_lines = Vec::new();
    let mut cast_warned = false;
    for message in messages {
        let text = message
            .get("message")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if why3_aborted(&text) {
            anomaly_count += 1;
            if anomalies.len() < ANOMALY_SAMPLE {
                anomalies.push(
                    message
                        .get("message")
                        .cloned()
                        .unwrap_or_else(|| json!(null)),
                );
            }
        }
        if text.contains("cast with incompatible pointer") {
            // Recorded from the text, not from the line list below. WP does not
            // always attach a source location to this warning, and when it does
            // not, deriving "a cast was involved" from a non-empty line list
            // sends a Typed+nocast anomaly to self_check instead of the
            // Typed+cast retry that is the whole remedy. The lines are context.
            cast_warned = true;

            // Deduplicated by membership rather than by Vec::dedup, which drops
            // only adjacent repeats: WP interleaves the warnings of several
            // goals, so the same line comes back non-adjacently. Reported in
            // the order WP first warned about it.
            //
            // A sample of the offending lines, not the set of them. WP logs
            // this warning with Warning.kprintf ~once:true and renders only the
            // source and target types, so two casts of the same type pair at
            // different lines produce identical text and Frama-C suppresses the
            // second. The routing decision only asks whether the list is
            // non-empty, which is unaffected; a reader chasing every cast wants
            // the source, not this field.
            if let Some(line) = message
                .pointer("/source/line")
                .filter(|line| !cast_lines.contains(*line))
            {
                cast_lines.push(line.clone());
            }
        }
    }
    if anomaly_count == 0 {
        return json!(null);
    }

    let nocast = model.is_some_and(|model| model.to_ascii_lowercase().contains("nocast"));
    let cast_involved = cast_warned;

    let (kind, reason, next_action) = if nocast && cast_involved {
        (
            "why3_anomaly_with_pointer_cast",
            "Why3 aborted, so no prover answered these goals and their FAILED status is not a \
             verdict on the C code or the ACSL. WP also warned about casts between incompatible \
             pointer types at the lines below, and the model in force refuses casts. Re-run under \
             Typed+cast before changing an annotation: an anomaly is not an unprovable goal.",
            json!({
                "tool": "run_wp",
                "args": {"model": "Typed+cast", "cache": "None"},
                "reason": "Prove the same obligations under a model that admits the pointer casts \
                           this code performs. If they prove there, the nocast run said nothing \
                           about them. The goal list then holds both models: a goal named \
                           typed_nocast_... is the crashed run's record, not a second failure, and \
                           only the typed_cast_... rows are this verdict.",
            }),
        )
    } else {
        (
            "why3_anomaly",
            "Why3 aborted, so no prover answered these goals and their FAILED status is not a \
             verdict on the C code or the ACSL. Establish the toolchain versions before changing \
             an annotation.",
            json!({
                "tool": "self_check",
                "args": {},
                "reason": "Record the Frama-C, Why3, and prover versions the anomaly came from \
                           before touching the specification.",
            }),
        )
    };

    json!({
        "kind": kind,
        "confidence": "high",
        "model": model,
        "reason": reason,
        "anomaly_count": anomaly_count,
        "anomalies": anomalies,
        "anomalies_truncated": anomaly_count > ANOMALY_SAMPLE,
        "cast_warning_lines": cast_lines,
        "cast_warning_lines_are_a_sample": true,
        "next_action": next_action,
    })
}

/// The memory-model hypotheses WP assumed while discharging this run's goals.
///
/// WP's Typed model is sound for a function only under separation conditions it
/// does not derive: a pointer formal and a global address in one frame are
/// distinct locations to the model whether or not the caller keeps them apart.
/// WP states them and proves the function anyway. Measured on Frama-C 32.1,
/// "void two(int *p) { g = 1; *p = 2; }" with a contract over both locations
/// proves every goal, and a caller passing "&g" proves too, while at run time
/// the postcondition is false. So a goal record cannot carry this: every goal
/// is valid, and the only evidence is the warning.
///
/// Read off the message stream for the same reason "wp_backend_diagnosis" is,
/// and it is the whole reason "drain_messages" keeps WARNING records.
///
/// Two matchers, in that order, and both require the record to be WP's. The
/// structural one is a "category" of "hypothesis", which is what the log record
/// getLogs returns carries for a warning emitted under a warning key. Measured
/// on 32.1 that is not this warning: "-wp-warn-key hypothesis=inactive" leaves
/// it in place and only "-wp-no-warn-memory-model" removes it, so the category
/// is absent and the text matcher is what fires. The structural branch is kept
/// because it costs one comparison and a later Frama-C giving this warning a
/// key would otherwise be a silent regression to prose matching. Each entry
/// says which branch produced it, so an empty result and a missed category are
/// different answers.
///
/// Ordered by function name rather than by arrival. The result reaches a
/// receipt through the incomplete[] digest, which hashes this array as it
/// stands, and WP's warning order is not a property of the program.
pub fn wp_memory_model_hypotheses(messages: &[serde_json::Value]) -> Vec<serde_json::Value> {
    collect_memory_model_hypotheses(messages)
}

/// A hypothesis entry's function, borrowed.
///
/// as_str already yields a slice of the entry and every caller only reads it,
/// so the owned form allocated and freed twice per comparison for an ordering
/// that never needed one.
fn hypothesis_function_name(entry: &serde_json::Value) -> &str {
    entry
        .get("function")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
}

/// Two readings of the same program's hypotheses, merged.
///
/// For the isolated retry, which runs one frama-c per prover and can have
/// several die at different points, each printing a different prefix of what
/// WP had to say. Keeping one reading drops what another got further to reach,
/// and keeping every attempt's raw output to parse at the end grows with the
/// number of attempts times the size of a WP log.
///
/// The rules are the collector's, applied to records instead of to text.
/// Deduplicated by function, because a hypothesis is a property of the
/// function and the model rather than of the prover an attempt used.
///
/// Where both readings name one function the longer wins, not the first. An
/// attempt that died inside a block printed a prefix of it, so two readings of
/// one function are not interchangeable, and taking the first is the same
/// under-report this merge exists to prevent, one level down. The whole entry
/// is replaced rather than the clause lists unioned, because hypothesis_count,
/// the bounded sample and the truncation flag are three views of one parse and
/// mixing two parses makes them disagree.
///
/// The unparsed count is the larger of the two rather than the sum, because
/// every attempt analyses the same program and prints the same unreadable
/// warnings, so adding them would report one warning as several.
///
/// Sorted by name with the sentinel last, because this array is hashed into
/// the receipt through incomplete[] and which prover died first is not a
/// property of the program.
pub fn merge_memory_model_hypotheses(
    into: Vec<serde_json::Value>,
    from: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    let unparsed_of = |entries: &[serde_json::Value]| -> u64 {
        entries
            .iter()
            .filter_map(|entry| {
                entry
                    .get("unparsed_warning_count")
                    .and_then(serde_json::Value::as_u64)
            })
            .sum()
    };
    let unparsed = unparsed_of(&into).max(unparsed_of(&from));
    let named =
        |entry: &serde_json::Value| entry.get("function").is_some_and(|name| !name.is_null());

    let clauses = |entry: &serde_json::Value| -> u64 {
        entry
            .get("hypothesis_count")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    let mut merged: Vec<serde_json::Value> = into.into_iter().filter(named).collect();
    for entry in from.into_iter().filter(named) {
        match merged
            .iter_mut()
            .find(|kept| kept.get("function") == entry.get("function"))
        {
            Some(kept) if clauses(&entry) > clauses(kept) => *kept = entry,
            Some(_) => {}
            None => merged.push(entry),
        }
    }
    merged
        .sort_by(|left, right| hypothesis_function_name(left).cmp(hypothesis_function_name(right)));
    if unparsed > 0 {
        merged.push(json!({
            "function": null,
            "hypotheses": [],
            "hypothesis_count": 0,
            "hypotheses_truncated": false,
            "unparsed_warning_count": unparsed,
            "source_location": serde_json::Value::Null,
            "matched_by": "log_category",
        }));
    }
    merged
}

/// The same reading, over the raw output of a command-line Frama-C run.
///
/// This is the entry point that has input in practice. The socket never
/// carries the warning, so the record-level reader above answers empty on
/// every real session and is kept for the one path that does see WP warnings
/// as records, and as the place the record shape is pinned by tests.
///
/// The text arrives as one blob rather than as log records, so it is wrapped in
/// a single synthetic record carrying WP's plug-in name. The block scoping
/// inside does the rest: a command-line run prints every function's block into
/// one stream, and the parse is per block rather than per record.
pub fn wp_memory_model_hypotheses_in_text(text: &str) -> Vec<serde_json::Value> {
    collect_memory_model_hypotheses(&[json!({
        "kind": "WARNING",
        "plugin": "wp",
        "message": text,
    })])
}

/// Call-site property prefixes from the names WP assigned to its own
/// generated behaviors. A user behavior can occupy the default name, in
/// which case WP prints a different name, such as wp_typed_nocast_0.
pub(crate) fn memory_model_call_properties(text: &str) -> HashMap<String, String> {
    hypothesis_blocks(text, MEMORY_MODEL_HYPOTHESIS_MARKER)
        .into_iter()
        .filter_map(|(function, block)| {
            let (_, after) = block.split_once("behavior ")?;
            let (behavior, _) = after.split_once(':')?;
            let behavior = behavior.trim();
            if behavior.is_empty() || !behavior.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return None;
            }
            Some((format!("{function}_{behavior}_requires"), function))
        })
        .collect()
}

const MEMORY_MODEL_HYPOTHESIS_MARKER: &str = "Memory model hypotheses for function";

fn collect_memory_model_hypotheses(messages: &[serde_json::Value]) -> Vec<serde_json::Value> {
    // The fixed prefix WP prints before the function name. Unlike the abort
    // wording, this is not a label drawn from a table of goal kinds: it is
    // emitted once per function, and the function's own name follows it in
    // quotes, so the match identifies a function rather than a class of goals.

    let mut found: Vec<serde_json::Value> = Vec::new();
    let mut unparsed = 0usize;
    let mut unparsed_source = json!(null);
    let mut unparsed_matched_by = "log_category";

    for message in messages {
        // Both branches require WP. Another plug-in quoting this text in a
        // message of its own is not a statement about WP's memory model, and
        // another plug-in's "hypothesis" category is its own.
        if message.get("plugin").and_then(|value| value.as_str()) != Some("wp") {
            continue;
        }
        let text = message
            .get("message")
            .and_then(|value| value.as_str())
            .unwrap_or_default();
        let by_category =
            message.get("category").and_then(|value| value.as_str()) == Some("hypothesis");
        let blocks = hypothesis_blocks(text, MEMORY_MODEL_HYPOTHESIS_MARKER);
        if !by_category && blocks.is_empty() {
            continue;
        }
        let matched_by = if by_category {
            "log_category"
        } else {
            "message_text"
        };

        // A record matched on category alone whose wording this cannot parse is
        // counted rather than dropped, because dropping it would be the silence
        // the fail-loud rule forbids, and counted rather than listed because
        // repeats of it would otherwise consume the bounded sample below.
        if blocks.is_empty() {
            unparsed += 1;
            if unparsed == 1 {
                unparsed_source = message
                    .get("source")
                    .cloned()
                    .unwrap_or_else(|| json!(null));
                unparsed_matched_by = matched_by;
            }
            continue;
        }

        for (function, block) in blocks {
            // One entry per function. WP prints this once per function per run,
            // and a check drains once, so a repeat here is a second run_wp in
            // the same call rather than a second hypothesis.
            if found
                .iter()
                .any(|entry| entry.get("function").and_then(|f| f.as_str()) == Some(&*function))
            {
                continue;
            }
            let (hypotheses, total) = hypothesis_clauses(&block);
            found.push(json!({
                "function": function,
                "hypotheses": hypotheses,
                "hypothesis_count": total,
                "hypotheses_truncated": total > hypotheses.len(),
                "source_location": message.get("source").cloned().unwrap_or_else(|| json!(null)),
                "matched_by": matched_by,
            }));
        }
    }

    found
        .sort_by(|left, right| hypothesis_function_name(left).cmp(hypothesis_function_name(right)));

    if unparsed > 0 {
        found.push(json!({
            "function": null,
            "hypotheses": [],
            "hypothesis_count": 0,
            "hypotheses_truncated": false,
            "unparsed_warning_count": unparsed,
            "source_location": unparsed_source,
            "matched_by": unparsed_matched_by,
        }));
    }
    found
}

/// Every hypothesis block in one warning, as (function, block text) pairs.
///
/// Scoped to the block rather than to the record. A clause line anywhere else
/// in the message is not a hypothesis, and a record carrying the marker twice
/// would otherwise pair the first function with every clause in it.
///
/// The block runs from the marker to the closing "*/" of the behavior comment
/// WP prints, or to the next marker when there is no closing token, so a
/// truncated message yields the clauses it does carry rather than nothing.
fn hypothesis_blocks(text: &str, marker: &str) -> Vec<(String, String)> {
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(marker) {
        let after = &rest[at + marker.len()..];
        let Some(function) = quoted_name(after) else {
            rest = after;
            continue;
        };
        let stop = match (after.find("*/"), after.find(marker)) {
            (Some(close), Some(next)) => close.min(next),
            (Some(close), None) => close,
            (None, Some(next)) => next,
            (None, None) => after.len(),
        };
        blocks.push((function, after[..stop].to_string()));
        rest = &after[stop..];
    }
    blocks
}

/// The name between the first pair of single quotes.
///
/// Returns None rather than a guess when the shape is not the one measured,
/// which is what makes a category-only match visible in the payload instead of
/// inventing a name.
fn quoted_name(text: &str) -> Option<String> {
    let open = text.find('\'')?;
    let rest = &text[open + 1..];
    let close = rest.find('\'')?;
    let name = &rest[..close];
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

/// Where a clause keyword starts in a collapsed segment, at a word boundary.
///
/// A boundary check rather than a bare find, so an identifier ending in one of
/// these words does not open a clause that then swallows the text before it.
fn clause_keyword_at(text: &str, keyword: &str) -> Option<usize> {
    let mut from = 0usize;
    while let Some(at) = text[from..].find(keyword) {
        let at = from + at;
        let boundary = at == 0
            || text[..at]
                .chars()
                .next_back()
                .is_some_and(|previous| !previous.is_alphanumeric() && previous != '_');
        if boundary {
            return Some(at);
        }
        from = at + keyword.len();
    }
    None
}

/// The clause list of one hypothesis block, with the untruncated count.
///
/// Split on the statement terminator rather than on lines, because a clause WP
/// wraps over two lines is one clause and a line-wise reader drops it silently.
/// The behavior wrapper and the redeclared prototype are not clauses: pasting
/// either into a contract is a syntax error, and the point of carrying the text
/// is that a caller can paste it.
fn hypothesis_clauses(block: &str) -> (Vec<String>, usize) {
    // Bounded because this goes in a payload. WP prints one clause per
    // separated pair, so a function with many pointer formals over many globals
    // is quadratic in principle; measured runs print one or two. The caller
    // reports the untruncated count beside the sample.
    const CLAUSE_SAMPLE: usize = 16;

    let mut clauses: Vec<String> = Vec::new();

    // Dedup against every clause seen, not against the bounded sample. Reading
    // the sample was wrong past its cap: once it stops growing, a repeat of a
    // clause that never made it in is no longer recognised as a repeat, and the
    // count reported beside the sample rises for text WP printed twice.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut total = 0usize;
    for statement in block.split(';') {
        // Collapse the whitespace WP uses to indent a wrapped clause, so a
        // two-line clause reads as the one line a caller pastes.
        let collapsed = statement.split_whitespace().collect::<Vec<_>>().join(" ");

        // The clause does not start the segment. WP opens the block with the
        // function name and a "behavior wp_typed:" header, and the split leaves
        // both glued to the first clause, so the keyword is found rather than
        // matched at position zero. Earliest keyword, because the header
        // precedes it; at a word boundary, so a predicate mentioning one of
        // these words inside an identifier does not start a clause.
        let Some(at) = ["requires ", "ensures ", "assigns "]
            .iter()
            .filter_map(|keyword| clause_keyword_at(&collapsed, keyword))
            .min()
        else {
            continue;
        };
        let clause = format!("{};", &collapsed[at..]);
        if !seen.insert(clause.clone()) {
            continue;
        }
        total += 1;
        if clauses.len() < CLAUSE_SAMPLE {
            clauses.push(clause);
        }
    }
    (clauses, total)
}

pub fn wp_failure_kind_from_tasks(
    tasks: &serde_json::Value,
    triage: &serde_json::Value,
) -> &'static str {
    let triage_kind = triage
        .get("kind")
        .and_then(|value| value.as_str())
        .unwrap_or("none");
    if triage_kind != "none" {
        return wp_failure_kind("prover_unknown", triage_kind);
    }
    let text = tasks.to_string().to_ascii_lowercase();

    // Structural, and ahead of the text branches below, because the tasks
    // payload carries goal records and no log text at all: a goal a prover
    // failed to run comes back as a bare FAILED, and matching the abort's
    // wording against a serialized goal finds nothing. Ahead of
    // wp_tasks_contain_unproved_goal too, which counts "failed" among the
    // statuses it calls unproved and would file a crashed backend as one more
    // proof obligation to go and read.
    if wp_tasks_contain_failed_goal(tasks) {
        "frama_c_internal"
    } else if text.contains("prover")
        && (text.contains("not found")
            || text.contains("unknown")
            || text.contains("missing")
            || text.contains("not available"))
    {
        "missing_prover"
    } else if text.contains("why3")
        && (text.contains("config")
            || text.contains("configuration")
            || text.contains("not configured")
            || text.contains("no prover")
            || text.contains("not found"))
    {
        "missing_why3_config"
    } else if wp_tasks_contain_unproved_goal(tasks) {
        "proof_obligation"
    } else {
        "none"
    }
}

/// Whether the payload holds a goal whose consolidated status the caller cares
/// about, anywhere in it.
///
/// One walk, because the goal-shape test is the part worth stating once: a new
/// goal-identifying key added in one copy and missed in the other splits "is
/// this a proof obligation" from "did the backend crash on it" silently, since
/// a walk that recognises nothing just answers false.
fn wp_tasks_contain_goal_with_status(
    value: &serde_json::Value,
    accept: &dyn Fn(&str) -> bool,
) -> bool {
    match value {
        serde_json::Value::Array(values) => values
            .iter()
            .any(|value| wp_tasks_contain_goal_with_status(value, accept)),
        serde_json::Value::Object(object) => {
            let has_goal_id = object.contains_key("stable_goal_id")
                || object.contains_key("goal_kind")
                || object.contains_key("property_marker");
            if has_goal_id && crate::mcp::status::consolidated_status(value).is_some_and(accept) {
                return true;
            }
            object
                .values()
                .any(|value| wp_tasks_contain_goal_with_status(value, accept))
        }
        _ => false,
    }
}

/// A goal whose prover run failed. WP stamps FAILED when the prover process
/// itself failed, a crashed Why3 driver included, so this is the attribution
/// the message text cannot give: the abort names a goal kind from a fixed
/// table, never a goal.
fn wp_tasks_contain_failed_goal(value: &serde_json::Value) -> bool {
    wp_tasks_contain_goal_with_status(value, &crate::mcp::status::status_is_failed)
}

fn wp_tasks_contain_unproved_goal(value: &serde_json::Value) -> bool {
    wp_tasks_contain_goal_with_status(value, &|status| {
        matches!(status, "unknown" | "invalid" | "failed")
    })
}

pub fn wp_prover_result(goal: &serde_json::Value) -> serde_json::Value {
    json!({
        "status": goal.get("status").cloned().unwrap_or_else(|| json!(null)),
        "raw_status": goal.get("raw_status").cloned().unwrap_or_else(|| json!(null)),
        "normalized_status": goal.get("normalized_status").cloned().unwrap_or_else(|| json!(null)),
        "raw_property_status": goal.get("raw_property_status").cloned().unwrap_or_else(|| json!(null)),
        "normalized_property_status": goal.get("normalized_property_status").cloned().unwrap_or_else(|| json!(null)),
        "counts_as_progress": goal.get("counts_as_progress").cloned().unwrap_or_else(|| json!(false)),
        "vacuous": goal.get("vacuous").cloned().unwrap_or_else(|| json!(false)),
        "requires_hypotheses": goal.get("requires_hypotheses").cloned().unwrap_or_else(|| json!(false)),
    })
}
