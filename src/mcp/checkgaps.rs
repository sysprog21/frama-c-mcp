//! What makes a check incomplete, and what to do about it.
//!
//! Split out of analysis.rs, which was 5,664 lines with 2,600 of free
//! functions above one impl block that #[tool_router] pins together. This band
//! is the part with a name: every gap code check reports, the guidance behind
//! it, and the next call it recommends. The test side already recognized the
//! seam, since tests/unit/check-gaps.rs came out of tests/unit/server.rs for
//! the same reason and covers exactly this.
//!
//! Nothing here touches a client or a lock. It reads the payloads the tool
//! methods assembled and answers from them alone, which is what made it
//! separable when the rest of that file is a sequence over the live instance.

use super::*;
// The verdict predicates, split out of analysis.rs.
use super::verdicts::*;

// The band this came out of. The dependency runs one way at the item level, but
// analysis.rs also calls back into here, so both carry a glob rather than a
// list that goes stale on the next move.
use super::analysis::*;

/// What to say when no alarm and no goal offers a next target.
///
/// "Nothing to target" and "nothing wrong" are different sentences, and the
/// fallback used to write the second when it meant the first. A gap with no
/// call behind it is the normal case for an assumption or a disabled stage.
/// What check tells the caller to do next.
///
/// Its own function, against CLAUDE.md's older claim that check_payload has no
/// independent sub-unit. Everything else in that function is a sequence over
/// the live instance; this is a pure derivation with seven inputs and one
/// answer, and pulling it out is what gave the ceiling somewhere to give.
pub struct NextCallInputs<'a> {
    pub backend_diagnosis: &'a serde_json::Value,
    pub anomaly_left_goals_unjudged: bool,
    pub eva_alarms: &'a serde_json::Value,
    pub wp: &'a serde_json::Value,
    pub wp_goals: &'a serde_json::Value,
    pub incomplete: &'a [serde_json::Value],
    pub wanted: WantedAnalyses,
    pub function: Option<&'a str>,
}

pub fn check_next_call(inputs: NextCallInputs<'_>) -> serde_json::Value {
    // Ordered after "incomplete" so the fallback can name the gaps it found.
    // Not every gap has an alarm or a goal to point at: an axiom leaves every
    // one of them valid, and a fallback that cannot name it reads as all clear
    // next to a verdict of incomplete.
    //
    // The backend diagnosis comes first for the same reason a timeout is read
    // before a goal's text: reading a VC no prover ever received sends the
    // caller to rewrite an annotation that was never judged.
    //
    // Gated on the same condition as the incomplete entry above: an abort that
    // cost no goal its verdict should not displace the call that targets a goal
    // which is still open.
    let NextCallInputs {
        backend_diagnosis,
        anomaly_left_goals_unjudged,
        eva_alarms,
        wp,
        wp_goals,
        incomplete,
        wanted,
        function,
    } = inputs;
    let isolated = super::wpcli::is_isolated_wp_run(wp);

    backend_diagnosis
        .get("next_action")
        .filter(|value| anomaly_left_goals_unjudged && value.is_object())
        .cloned()
        .or_else(|| {
            if isolated {
                return None;
            }
            first_unproved_lemma_next_call(eva_alarms, wp_goals)
        })
        .or_else(|| first_alarm_next_call(eva_alarms))
        .or_else(|| first_wp_goal_next_call(wp_goals, function))
        .or_else(|| isolated.then(|| isolated_wp_next_call(wp)))

        // Only once both sequential analyses ran: with one left out, asking for
        // it is the next call, and the fallback below says so.
        .or_else(|| concurrent_program_next_call(incomplete).filter(|_| wanted.eva && wanted.wp))
        .unwrap_or_else(|| {
            // An analysis the caller left out is answered by asking for it, not
            // by reading the table it never filled. Pointing at get_wp_goals
            // after a run that skipped WP sends the caller to a list that is
            // empty because nothing produced it.
            let (tool, args) = if wanted.eva && wanted.wp {
                ("get_wp_goals", json!({"want": ["counts"]}))
            } else {
                ("check", json!({"want": ["eva", "wp"]}))
            };

            // A clean run is exactly when vacuity is worth testing, and exactly
            // when nothing else prompts for it. check runs no smoke tests
            // unless asked, so it cannot see a contract that proves by
            // excluding its own branch: the goals are valid, the verdict is
            // proved, and an over-strong requires has quietly removed the case
            // the function exists to handle.
            //
            // Carried in the reason rather than by redirecting the call. Two
            // stronger versions were tried and both were wrong: as an
            // incomplete[] code it gated the verdict, so "proved" became
            // unreachable and the abs-int canary went red; as a replacement
            // tool it broke the recommendation this payload has always made on
            // a clean run.
            let reason = if incomplete.is_empty() {
                "Every goal is valid, which says the code matches the contract, not that \
                 the contract was worth matching. Smoke tests, which look for vacuity, are off by default: check \
                 {smoke: true} is the check that sees an over-strong requires, which proves \
                 everything and silently excludes the branch it forbids."
                    .to_string()
            } else {
                check_blocked_reason(incomplete)
            };
            json!({
                "tool": tool,
                "args": args,
                "reason": reason,
            })
        })
}

fn isolated_wp_next_call(wp: &serde_json::Value) -> serde_json::Value {
    let config = &wp["effective_wp_config"];
    let functions = config.get("functions")
        .filter(|value| value.as_array().is_some_and(|functions| !functions.is_empty()));
    let mut args = serde_json::Map::new();
    for (name, value) in [
        ("functions", functions),
        ("model", config.get("model")),
        ("prop", config.pointer("/prop/requested")),
        ("timeout", config.pointer("/timeout_seconds/effective")),
        ("par", config.pointer("/parallel/effective")),
        ("steps", config.get("steps")),
        ("smoke", config.pointer("/smoke/effective").filter(|value| value.as_bool() == Some(true))),
    ] {
        if let Some(value) = value.filter(|v| !v.is_null()) {
            args.insert(name.to_string(), value.clone());
        }
    }
    json!({
        "tool": "run_wp",
        "args": args,
        "reason": "Use the socket-backed WP route to diagnose individual goals. Its prover configuration can differ from the isolated attempts.",
    })
}

/// After every open alarm and goal: a concurrent program whose sequential
/// analysis is otherwise clean is exactly the case where the next useful call
/// is the one that looks at interleavings. It reads the loaded project's files.
///
/// Only for pthread_create, the one creation call analyze_concurrency reads: on
/// a C11 thrd_create program it would answer "no threads", which reads as
/// clean.
fn concurrent_program_next_call(incomplete: &[serde_json::Value]) -> Option<serde_json::Value> {
    incomplete
        .iter()
        .any(|item| {
            item["code"] == incomplete_code::CONCURRENT_PROGRAM
                && item["thread_creation"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|name| name == "pthread_create"))
        })
        .then(|| {
            json!({
                "tool": "analyze_concurrency",
                "args": {},
                "reason": "The program creates threads and every sequential obligation that \
                           remains open is listed above it, so what is left unexamined is the \
                           interleaving: race and deadlock candidates.",
            })
        })
}

pub fn check_blocked_reason(incomplete: &[serde_json::Value]) -> String {
    let codes = incomplete
        .iter()
        .filter_map(|item| item.get("code").and_then(|code| code.as_str()))
        .collect::<Vec<_>>();
    if codes.is_empty() {
        return "EVA and WP did not report an immediate non-valid target.".to_string();
    }
    let blocking = if codes.len() == 1 {
        "one gap still blocks"
    } else {
        "several gaps still block"
    };
    format!(
        "No non-valid alarm or goal to target, but {blocking} a proved verdict: {}.",
        codes.join(", ")
    )
}

/// Every reason check can put in its incomplete array, named once.
///
/// These are a published vocabulary: docs/architecture.md freezes
/// them, README tabulates them, and agents branch on them. They were thirteen
/// string literals spread over one match and eight push sites, so nothing
/// connected the emitters to the documents, and the set drifted twice before
/// anyone noticed.
///
/// ALL is what the documents are checked against. It does not stop someone
/// writing a bare literal at a new push site, and no cheap thing does for a
/// string vocabulary; what it does is make the bare literal the odd one out
/// next to its neighbours, and give the doc test something to compare that is
/// not a grep of the source.
///
/// The cap sits on the module rather than on each item, so the doc test in
/// server's test child reaches ALL without any one const being widened to the
/// whole crate.
pub mod incomplete_code {
    pub const RTE_DISABLED: &str = "RTE_DISABLED";
    pub const RTE_GUARANTEED: &str = "RTE_GUARANTEED";
    pub const RTE_DIAGNOSTICS_UNAVAILABLE: &str = "RTE_DIAGNOSTICS_UNAVAILABLE";
    pub const EVA_NOT_RUN: &str = "EVA_NOT_RUN";
    pub const WP_NOT_RUN: &str = "WP_NOT_RUN";
    pub const WP_STILL_RUNNING: &str = "WP_STILL_RUNNING";
    pub const WP_ISOLATED_GOALS_UNAVAILABLE: &str = "WP_ISOLATED_GOALS_UNAVAILABLE";
    pub const ALARM_NOT_VALID: &str = "ALARM_NOT_VALID";
    pub const GOAL_NOT_VALID: &str = "GOAL_NOT_VALID";
    pub const PROVER_TIMEOUT: &str = "PROVER_TIMEOUT";
    pub const PROPERTY_DEAD: &str = "PROPERTY_DEAD";
    pub const PROPERTY_VACUOUS: &str = "PROPERTY_VACUOUS";
    pub const PROPERTY_DISPROVED: &str = "PROPERTY_DISPROVED";
    pub const PROPERTY_INCONSISTENT: &str = "PROPERTY_INCONSISTENT";
    pub const LEMMA_NOT_PROVED: &str = "LEMMA_NOT_PROVED";
    pub const ASSUMED_VALID: &str = "ASSUMED_VALID";
    pub const ASSUMED_CALLEE_CONTRACT: &str = "ASSUMED_CALLEE_CONTRACT";
    pub const INDIRECT_CALL_UNRESOLVED: &str = "INDIRECT_CALL_UNRESOLVED";
    pub const UNCONSTRAINED_ASSIGNS: &str = "UNCONSTRAINED_ASSIGNS";
    pub const RESULT_UNCONSTRAINED: &str = "RESULT_UNCONSTRAINED";
    pub const UNPROVED_ASSUMPTION: &str = "UNPROVED_ASSUMPTION";
    pub const VALID_UNDER_HYP: &str = "VALID_UNDER_HYP";
    pub const EVA_NOT_REQUESTED: &str = "EVA_NOT_REQUESTED";
    pub const WP_NOT_REQUESTED: &str = "WP_NOT_REQUESTED";
    pub const WP_BACKEND_ANOMALY: &str = "WP_BACKEND_ANOMALY";
    pub const WP_MEMORY_MODEL_HYPOTHESIS: &str = "WP_MEMORY_MODEL_HYPOTHESIS";
    pub const WP_MEMORY_MODEL_UNCHECKED: &str = "WP_MEMORY_MODEL_UNCHECKED";
    pub const AST_ASM_CLOBBER: &str = "AST_ASM_CLOBBER";
    pub const AST_UNKNOWN_ATTRIBUTE: &str = "AST_UNKNOWN_ATTRIBUTE";
    pub const AST_UNCLASSIFIED_WARNING: &str = "AST_UNCLASSIFIED_WARNING";
    pub const AST_PARSE_DIAGNOSTICS_UNAVAILABLE: &str = "AST_PARSE_DIAGNOSTICS_UNAVAILABLE";
    pub const WP_VERIFICATION_SKIPPED: &str = "WP_VERIFICATION_SKIPPED";
    pub const WP_ANNOTATION_SKIPPED: &str = "WP_ANNOTATION_SKIPPED";
    pub const WP_UNSOUND_ENCODING: &str = "WP_UNSOUND_ENCODING";
    pub const WP_ALLOCATION_UNMODELED: &str = "WP_ALLOCATION_UNMODELED";
    pub const WP_ALLOCATION_EVIDENCE_UNAVAILABLE: &str = "WP_ALLOCATION_EVIDENCE_UNAVAILABLE";
    pub const GENERATED_CALLEE_SPEC: &str = "GENERATED_CALLEE_SPEC";
    pub const WP_WEAKENED_MODEL: &str = "WP_WEAKENED_MODEL";
    pub const SMOKE_TEST_FAILED: &str = "SMOKE_TEST_FAILED";
    pub const SMOKE_TEST_UNCHECKED: &str = "SMOKE_TEST_UNCHECKED";
    pub const RTE_REDUCED: &str = "RTE_REDUCED";
    pub const CHECK_NARROWED_BY_PROP: &str = "CHECK_NARROWED_BY_PROP";
    pub const WP_MESSAGES_TRUNCATED: &str = "WP_MESSAGES_TRUNCATED";
    pub const WP_GOALS_CHANGED_UNDER_CHECK: &str = "WP_GOALS_CHANGED_UNDER_CHECK";
    pub const REACHABILITY_PROPERTY_UNENCODED: &str = "REACHABILITY_PROPERTY_UNENCODED";
    pub const CONCURRENT_PROGRAM: &str = "CONCURRENT_PROGRAM";
    pub const COMPILE_FLAGS_DROPPED: &str = "COMPILE_FLAGS_DROPPED";
    pub const PINNED_PROPERTY_MISSING: &str = "PINNED_PROPERTY_MISSING";
    pub const PINNED_PROPERTY_NOT_PROVED: &str = "PINNED_PROPERTY_NOT_PROVED";
    pub const CONTRACT_DECORATIVE: &str = "CONTRACT_DECORATIVE";
    pub const CONTRACT_MUTANTS_UNCHECKED: &str = "CONTRACT_MUTANTS_UNCHECKED";

    // Only the doc comparison reads the list as a list; the emit sites name
    // codes one at a time. It used to be cfg(test) gated, which stopped meaning
    // anything when the tests moved out of this crate: an integration test
    // links the library built without that cfg.
    pub const ALL: &[&str] = &[
        RTE_DISABLED,
        RTE_GUARANTEED,
        RTE_DIAGNOSTICS_UNAVAILABLE,
        EVA_NOT_RUN,
        WP_NOT_RUN,
        WP_STILL_RUNNING,
        WP_ISOLATED_GOALS_UNAVAILABLE,
        ALARM_NOT_VALID,
        GOAL_NOT_VALID,
        PROVER_TIMEOUT,
        PROPERTY_DEAD,
        PROPERTY_VACUOUS,
        PROPERTY_DISPROVED,
        PROPERTY_INCONSISTENT,
        LEMMA_NOT_PROVED,
        ASSUMED_VALID,
        ASSUMED_CALLEE_CONTRACT,
        INDIRECT_CALL_UNRESOLVED,
        UNCONSTRAINED_ASSIGNS,
        RESULT_UNCONSTRAINED,
        UNPROVED_ASSUMPTION,
        VALID_UNDER_HYP,
        EVA_NOT_REQUESTED,
        WP_NOT_REQUESTED,
        WP_BACKEND_ANOMALY,
        WP_MEMORY_MODEL_HYPOTHESIS,
        WP_MEMORY_MODEL_UNCHECKED,
        AST_ASM_CLOBBER,
        AST_UNKNOWN_ATTRIBUTE,
        AST_UNCLASSIFIED_WARNING,
        AST_PARSE_DIAGNOSTICS_UNAVAILABLE,
        WP_VERIFICATION_SKIPPED,
        WP_ANNOTATION_SKIPPED,
        WP_UNSOUND_ENCODING,
        WP_ALLOCATION_UNMODELED,
        WP_ALLOCATION_EVIDENCE_UNAVAILABLE,
        GENERATED_CALLEE_SPEC,
        WP_WEAKENED_MODEL,
        SMOKE_TEST_FAILED,
        SMOKE_TEST_UNCHECKED,
        RTE_REDUCED,
        CHECK_NARROWED_BY_PROP,
        WP_MESSAGES_TRUNCATED,
        WP_GOALS_CHANGED_UNDER_CHECK,
        REACHABILITY_PROPERTY_UNENCODED,
        CONCURRENT_PROGRAM,
        COMPILE_FLAGS_DROPPED,
        PINNED_PROPERTY_MISSING,
        PINNED_PROPERTY_NOT_PROVED,
        CONTRACT_DECORATIVE,
        CONTRACT_MUTANTS_UNCHECKED,
    ];
}

/// The schema string on a check payload.
///
/// v2 allows new fields and new incomplete codes. Removing or renaming either
/// needs v3, and a consumer that does not recognise the string should stop
/// rather than guess.
///
/// v2 because "want" made a null analysis mean two things. Under v1 a null
/// "wp" said the reload failed, and a consumer could read it as a breakage;
/// now it can also say the caller never asked for WP. The pair of codes tells
/// them apart, but the field's meaning moved, and that is the change v1's own
/// rule sends to a new version rather than treating as additive.
pub const CHECK_SCHEMA: &str = "frama-c-mcp.check.v2";

/// Which analyses one call to check runs.
///
/// Two flags rather than the list of wants it is built from, because every
/// reader asks about one analysis at a time. A list makes each of those a
/// lookup, and a lookup answers "not wanted" to a misspelled name.
#[derive(Clone, Copy)]
pub struct WantedAnalyses {
    pub eva: bool,
    pub wp: bool,
}

impl WantedAnalyses {
    pub const BOTH: Self = Self {
        eva: true,
        wp: true,
    };

    /// Both unless the caller narrowed it. An empty list is read the same way
    /// as none at all: asking for nothing is a request nobody means, and
    /// answering it with a payload that proves nothing would be worse than
    /// answering the whole question.
    pub fn from_want(want: Option<&[CheckAnalysis]>) -> Self {
        match want {
            None | Some([]) => Self::BOTH,
            Some(wants) => Self {
                eva: wants.contains(&CheckAnalysis::Eva),
                wp: wants.contains(&CheckAnalysis::Wp),
            },
        }
    }
}

/// Gaps that follow from what the caller asked for rather than from what ran.
fn unrequested_analysis_gaps(
    incomplete: &mut Vec<serde_json::Value>,
    rte: Option<bool>,
    wp: &serde_json::Value,
    wanted: WantedAnalyses,
) {
    // An analysis nobody asked for is still an analysis that did not run, and
    // this array exists so that silence and clean are different answers. A
    // caller who skipped WP knows they skipped it; the point is that the
    // verdict cannot read "proved" on the strength of half a check.
    if !wanted.eva {
        incomplete.push(json!({
            "code": incomplete_code::EVA_NOT_REQUESTED,
            "reason": "check did not run EVA, so nothing here excludes the alarms it finds.",
        }));
    }
    if !wanted.wp {
        incomplete.push(json!({
            "code": incomplete_code::WP_NOT_REQUESTED,
            "reason": "check did not run WP, so nothing here is a proof.",
        }));
    }
    if rte == Some(false) {
        // Which half of the check the gap is about depends on what WP did.
        // run_wp generates WP's own RTE guards for every main-instance run, so
        // its goals cover runtime errors whatever the load said, while EVA ran
        // before them and its alarms do not. Saying both were excluded was true
        // while the kernel's -rte at load was the only source of these
        // annotations, and it now tells a caller to discard a WP verdict that
        // is sound. Read off the run rather than off the load flag, because the
        // run is what decided it.
        let wp_covered_runtime_errors = wanted.wp
            && wp
                .pointer("/effective_wp_config/rte")
                .and_then(serde_json::Value::as_bool)
                == Some(true);
        incomplete.push(json!({
            "code": incomplete_code::RTE_DISABLED,
            "reason": if wp_covered_runtime_errors {
                "check loaded without RTE annotations, so EVA's alarms exclude implicit runtime-error checks. WP generated its own RTE obligations in place for this run, so the goals do cover them."
            } else {
                "check ran without RTE annotations, so absence of alarms/goals excludes implicit runtime-error checks."
            },
        }));
    }
}

/// What check reports about logic definitions WP takes on trust.
///
/// WP turns a logic function or predicate definition into an axiom and never
/// checks that a recursive one terminates. One that does not, such as
/// "logic integer bad(integer n) = bad(n) + 1;", is inconsistent, and dawnr
/// measured a false postcondition reaching VERIFIED behind it, smoke tests
/// included: no smoke goal mentions the symbol, so the prover never unfolds it.
///
/// Reported rather than gated. A recursive definition is also how a correct
/// specification states a sum or a list length, and nothing this server can
/// run tells the two apart, so a gate would leave every such specification
/// incomplete with nothing to write that clears it. The field lets a reader
/// see the trust being placed; termination is theirs to argue.
///
/// "ran: false" with a reason when the plug-in could not be asked, so an empty
/// list always means none were found.
pub fn assumed_definitions(recursive_logic: Result<&serde_json::Value, String>) -> serde_json::Value {
    let reason = "WP assumes each recursive logic definition below as an axiom without \
                  checking that it terminates; one that does not makes every goal in scope \
                  provable. Each needs a decreasing argument and a base case it reaches.";
    match recursive_logic {
        Ok(answer) => match answer.get("definitions").and_then(serde_json::Value::as_array) {
            Some(definitions) => json!({
                "ran": true,
                "recursive_logic": definitions,
                "reason": if definitions.is_empty() { serde_json::Value::Null } else { json!(reason) },
            }),
            None => json!({
                "ran": false,
                "recursive_logic": [],
                "reason": format!("the plug-in answered without a definitions list: {answer}"),
            }),
        },
        Err(error) => json!({
            "ran": false,
            "recursive_logic": [],
            "reason": error,
        }),
    }
}

/// The SV-COMP harness functions whose call states the property, and the
/// precondition that turns each call into a proof obligation.
pub const SVCOMP_PROPERTY_FUNCTIONS: &[(&str, &str)] = &[
    ("reach_error", "requires \\false;"),
    ("__VERIFIER_error", "requires \\false;"),
    ("__VERIFIER_assert", "requires <its parameter> != 0;"),
];

/// A gap when an SV-COMP property is not encoded as a proof obligation.
///
/// An SV-COMP task encodes its property as "reach_error is never called",
/// usually behind "__VERIFIER_assert(P)". Neither is an annotation, so WP
/// generates no goal for P. Measured on afnp2014 with the property made false
/// and loop invariants added: 22 of 23 goals proved, and the one open goal was
/// a termination fact unrelated to it. Recognized by name only, so ordinary
/// code never reaches it; harness_encoding decides what counts as encoded.
///
/// Takes (name, encoded) for the harness functions the program declares. The
/// error functions decide when any is present, and every one of them must be
/// encoded: an encoded __VERIFIER_assert covers the failures that go through
/// it and says nothing about a direct "reach_error()" elsewhere, which an
/// earlier rule letting one encoded function clear the gap for all missed.
/// __VERIFIER_assert decides alone only when the program defines no error
/// function for it to reach. Every unencoded harness function is listed, so
/// the suggested preconditions cover the whole harness.
pub fn reachability_property_gap(functions: &[(String, bool)]) -> Option<serde_json::Value> {
    let is_error = |name: &str| name != "__VERIFIER_assert";
    let deciding: Vec<&(String, bool)> = if functions.iter().any(|(f, _)| is_error(f)) {
        functions.iter().filter(|(f, _)| is_error(f)).collect()
    } else {
        functions.iter().collect()
    };
    if deciding.iter().all(|(_, encoded)| *encoded) {
        return None;
    }
    let unencoded: Vec<serde_json::Value> = SVCOMP_PROPERTY_FUNCTIONS
        .iter()
        .filter(|(name, _)| functions.iter().any(|(f, encoded)| f == name && !encoded))
        .map(|(name, requires)| json!({"function": name, "suggested_requires": requires}))
        .collect();
    if unencoded.is_empty() {
        return None;
    }
    Some(json!({
        "code": incomplete_code::REACHABILITY_PROPERTY_UNENCODED,
        "reason": "The program states its property as an error call that must be unreachable, \
                   and no precondition on that call makes it a proof obligation, so no goal \
                   checks the property.",
        "functions": unencoded,
    }))
}

/// Thread-creation functions whose presence makes the program concurrent.
///
/// Read off the loaded function table, which keeps a library prototype only
/// when the program uses it, so a header that merely declares pthread_create
/// does not count.
pub const THREAD_CREATION_FUNCTIONS: &[&str] = &["pthread_create", "thrd_create"];

/// CONCURRENT_PROGRAM when the program creates threads.
///
/// Measured: with "counter++" in both main and a thread body, EVA reports one
/// function analyzed out of two and counter in {1}, because the libc stub for
/// pthread_create only assigns its thread handle. A verdict with no gap there
/// would be about a program that never runs its threads.
pub fn concurrent_program_gap(present: &[&str]) -> Option<serde_json::Value> {
    if present.is_empty() {
        return None;
    }
    Some(json!({
        "code": incomplete_code::CONCURRENT_PROGRAM,
        "reason": "The program creates threads, and EVA and WP analyze it sequentially: thread \
                   bodies are not analyzed from main, and no interleaving is considered.",
        "thread_creation": present,
    }))
}

/// COMPILE_FLAGS_DROPPED from the reload's compilation_database_dropped_flags.
/// Silence for a reload with no database, or with nothing dropped.
pub fn compile_flags_dropped_gap(reload: &serde_json::Value) -> Option<serde_json::Value> {
    // An unreadable database reports {"unreadable": reason}, which is not a
    // flag. Frama-C fails the same load on it, so the reload's own error is the
    // gap there.
    let dropped = reload
        .get("compilation_database_dropped_flags")
        .and_then(serde_json::Value::as_object)
        .filter(|flags| !flags.is_empty() && !flags.contains_key("unreadable"))?;
    Some(json!({
        "code": incomplete_code::COMPILE_FLAGS_DROPPED,
        "reason": "The compilation database builds with flags that change what the program \
                   means, and Frama-C drops them on import, so the analyzed program differs \
                   from the compiled one.",
        "flags": dropped,
    }))
}

/// The three verification targets check reports separately.
pub const VERIFICATION_TARGETS: &[&str] = &["memory_safety", "termination", "functional"];

/// Which target a WP goal belongs to, read off its WP id: a runtime-error
/// guard is memory safety, a terminates, loop variant or decreases goal is
/// termination, and everything else is functional.
pub fn goal_target(wpo: &str) -> &'static str {
    if wpo.contains("_rte_") {
        "memory_safety"
    } else if crate::mcp::server::wpclass::is_terminates_goal(wpo)
        || wpo.contains("_loop_variant")
        || wpo.contains("_decreases")
    {
        "termination"
    } else {
        "functional"
    }
}

/// The verdict split by target, for check's "established" field.
///
/// Informational, and built so it can never say more than the verdict: an
/// incomplete[] entry blocks every target unless it is a goal-level entry
/// (GOAL_NOT_VALID or PROVER_TIMEOUT) whose goal is known to belong to another
/// one. An axiom, a skipped function or a backend abort is about the whole run,
/// so it blocks all three. A target with no goal never holds, because nothing
/// was shown about it. So a "proved" verdict implies every target with goals
/// holds, and the converse is what the field adds: a run whose only open goal
/// is a termination goal still shows memory safety and functional correctness.
pub fn established_by_target(
    wp_goals: &serde_json::Value,
    incomplete: &[serde_json::Value],
) -> serde_json::Value {
    // Each non-smoke goal with its target, placed once.
    let goals: Vec<(&serde_json::Value, &'static str)> = wp_goals
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|goal| goal["smoke"] != true)
        .filter_map(|goal| Some((goal, goal_target(crate::mcp::server::wpclass::goal_id_after_owner(goal)?))))
        .collect();
    let target_by_id: std::collections::HashMap<&str, &'static str> = goals
        .iter()
        .filter_map(|(goal, target)| Some((goal["stable_goal_id"].as_str()?, *target)))
        .collect();

    // Which targets each gap blocks. An entry whose goal cannot be placed
    // blocks everything, which is the safe reading.
    let blocked_by = |item: &serde_json::Value| -> Vec<&'static str> {
        let goal_level = item["code"] == incomplete_code::GOAL_NOT_VALID
            || item["code"] == incomplete_code::PROVER_TIMEOUT;
        let placed = goal_level
            .then(|| item["stable_goal_id"].as_str())
            .flatten()
            .and_then(|id| target_by_id.get(id).copied());
        match placed {
            Some(target) => vec![target],
            None => VERIFICATION_TARGETS.to_vec(),
        }
    };
    let blocked: std::collections::BTreeSet<&str> =
        incomplete.iter().flat_map(blocked_by).collect();

    let mut object = serde_json::Map::new();
    for target in VERIFICATION_TARGETS {
        let mine: Vec<&serde_json::Value> =
            goals.iter().filter(|(_, t)| t == target).map(|(goal, _)| *goal).collect();
        let open = mine
            .iter()
            .filter(|goal| !crate::mcp::status::own_status_is_proved(goal))
            .count();
        object.insert(
            target.to_string(),
            json!({
                "goals": mine.len(),
                "open": open,
                "holds": !mine.is_empty() && open == 0 && !blocked.contains(target),
            }),
        );
    }
    serde_json::Value::Object(object)
}

/// A predicate in the form two spellings of it share: no whitespace, the
/// printer's Unicode operators in their ASCII form, and "\\old(x)" unwrapped
/// around each of the given formals. Frama-C prints the property table with
/// "≤", "∀" and the like, and prints a formal inside a postcondition as
/// "\\old(x)" whether or not it was written so, which for a formal is what
/// plain "x" means anyway. Only formals: for a global the two differ, and
/// unwrapping there would let "n == \\old(n)" match the tautology "n == n".
pub fn normalize_predicate(text: &str, formals: &[&str]) -> String {
    use std::sync::OnceLock;
    static OLD_IDENT: OnceLock<regex::Regex> = OnceLock::new();
    let old_ident =
        OLD_IDENT.get_or_init(|| regex::Regex::new(r"\\old\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)").unwrap());
    let text = old_ident.replace_all(text, |caps: &regex::Captures| {
        if formals.contains(&&caps[1]) { caps[1].to_string() } else { caps[0].to_string() }
    });
    crate::mcp::acsl::ascii_acsl_operators(text.trim().trim_end_matches(';'))
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The property kinds whose predicate is read in the post-state, where the
/// printer writes a formal as "\\old(x)" whether or not it was written so.
pub const POST_STATE_KINDS: &[&str] = &["ensures", "exits", "breaks", "continues", "returns"];

/// The gaps a list of pins leaves, against the property table.
///
/// scopes maps a pinned function name to its declaration marker, which is how
/// a property row names its scope, and formals maps a declaration marker to
/// that function's formals. A pin naming a function that does not resolve
/// matches nothing, so it reports missing rather than silently widening to
/// every scope. Each row is compared under its own scope's formals, and the
/// cheap scope and kind tests run before the text is normalized.
pub fn pinned_property_gaps(
    pins: &[crate::mcp::types::PinnedProperty],
    properties: &[serde_json::Value],
    scopes: &std::collections::HashMap<String, String>,
    formals: &std::collections::HashMap<String, Vec<String>>,
) -> Vec<serde_json::Value> {
    let mut gaps = Vec::new();
    for pin in pins {
        let scope = pin.function.as_ref().map(|name| scopes.get(name));
        let matching: Vec<&serde_json::Value> = properties
            .iter()
            .filter(|row| match scope {
                None => true,
                Some(None) => false,
                Some(Some(marker)) => row["scope"].as_str() == Some(marker.as_str()),
            })
            .filter(|row| pin.kind.as_deref().is_none_or(|kind| row["kind"] == kind))
            .filter(|row| {
                // Only where the printer adds "\\old" around a formal, which is
                // the postcondition kinds. Elsewhere "\\old" is not implicit,
                // so unwrapping it there could let a pinned "x == \\old(x)"
                // match a weakened "x == x".
                let post_state = POST_STATE_KINDS.contains(&row["kind"].as_str().unwrap_or_default());
                let own: Vec<&str> = row["scope"]
                    .as_str()
                    .filter(|_| post_state)
                    .and_then(|marker| formals.get(marker))
                    .map(|names| names.iter().map(String::as_str).collect())
                    .unwrap_or_default();
                row.get("predicate")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|text| {
                        normalize_predicate(text, &own) == normalize_predicate(&pin.predicate, &own)
                    })
            })
            .collect();
        let pinned = json!({
            "predicate": pin.predicate,
            "function": pin.function,
            "kind": pin.kind,
        });
        if matching.is_empty() {
            gaps.push(json!({
                "code": incomplete_code::PINNED_PROPERTY_MISSING,
                "reason": "No property in the program matches this pin, so the property that \
                           was asked for is not what was proved.",
                "pinned": pinned,
            }));
        } else if !matching.iter().any(|row| crate::mcp::status::own_status_is_proved(row)) {
            let statuses: Vec<&str> = matching
                .iter()
                .map(|row| crate::mcp::status::own_status(row).unwrap_or("unknown"))
                .collect();
            gaps.push(json!({
                "code": incomplete_code::PINNED_PROPERTY_NOT_PROVED,
                "reason": "The pinned property is present and not proved.",
                "pinned": pinned,
                "statuses": statuses,
            }));
        }
    }
    gaps
}

/// The gaps a contract-mutant probe leaves. None for a null probe, which is
/// check's answer when mutants were not asked for; CONTRACT_MUTANTS_UNCHECKED
/// when they were and none could be judged; CONTRACT_DECORATIVE naming each
/// stub that proved the whole contract.
pub fn contract_mutant_gaps(probe: &serde_json::Value) -> Vec<serde_json::Value> {
    if probe.is_null() {
        return Vec::new();
    }
    if probe["ran"] != true {
        return vec![json!({
            "code": incomplete_code::CONTRACT_MUTANTS_UNCHECKED,
            "reason": probe["reason"].as_str().unwrap_or("the mutant probe did not run"),
        })];
    }
    let decorative: Vec<&serde_json::Value> = probe["mutants"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|m| m["verdict"] == "decorative")
        .collect();
    if decorative.is_empty() {
        return Vec::new();
    }
    vec![json!({
        "code": incomplete_code::CONTRACT_DECORATIVE,
        "reason": "A stub body proves every postcondition of the contract, so the proof does \
                   not distinguish the function from the stub.",
        "mutants": decorative,
    })]
}

/// Whether each present SV-COMP harness function has its property encoded,
/// as the (name, encoded) pairs reachability_property_gap reads.
///
/// Judged by what the precondition says, not by whether one exists. An error
/// function is encoded only by "requires \\false": then every call that can
/// reach it is an obligation no caller meets, and a call that cannot is the
/// property holding. __VERIFIER_assert is encoded only by a requires that is
/// its own parameter, or that parameter compared unequal to zero. Anything
/// weaker was accepted before and cleared the gap: "requires cond >= 0" lets
/// "__VERIFIER_assert(0)" through, and "requires 1 == 1" constrains nothing,
/// while a call-site goal for either proves only that the weak clause held.
/// Several requires are a conjunction, so one matching clause is enough.
/// present pairs a name with its declaration marker, the scope a property row
/// carries, and its formals, which the comparison unwraps "\\old" around.
pub fn harness_encoding(
    present: &[(String, String, Vec<String>)],
    properties: &[serde_json::Value],
) -> Vec<(String, bool)> {
    present
        .iter()
        .map(|(name, declaration, formals)| {
            let formals: Vec<&str> = formals.iter().map(String::as_str).collect();
            let encoding: Vec<String> = match (name.as_str(), formals.first()) {
                ("__VERIFIER_assert", Some(p)) => {
                    vec![format!("{p}!=0"), format!("0!={p}"), p.to_string(), format!("!({p}==0)")]
                }
                ("__VERIFIER_assert", None) => Vec::new(),
                _ => vec!["\\false".to_string()],
            };
            let encoded = properties.iter().any(|prop| {
                prop["kind"] == "requires"
                    && prop["scope"].as_str() == Some(declaration.as_str())
                    && prop["predicate"]
                        .as_str()
                        .is_some_and(|p| encoding.contains(&normalize_predicate(p, &formals)))
            });
            (name.clone(), encoded)
        })
        .collect()
}

/// The EVA computation state when it is anything but "computed".
///
/// EVA catches its own abort: "Eva not started because globals initialization
/// is not computable" sets the state to "aborted" and the compute request still
/// answers successfully, so the step looks like a clean run with no alarms.
/// The state is the one place the abort shows. A missing or non-string state
/// says nothing either way and is left to check_step_failed.
pub fn eva_unfinished_state(eva: &serde_json::Value) -> Option<&str> {
    eva.get("computation_state")
        .and_then(|state| state.as_str())
        .filter(|state| *state != "computed")
}

/// Gaps left by a step that failed, was skipped, or had not finished.
fn step_failure_gaps(
    incomplete: &mut Vec<serde_json::Value>,
    reload: &serde_json::Value,
    eva: &serde_json::Value,
    eva_alarms: &serde_json::Value,
    wp: &serde_json::Value,
    wp_goals: &serde_json::Value,
    wanted: WantedAnalyses,
) {
    // Both blocks are guarded, because a skipped analysis leaves its fields
    // null and null is how a failed one looks too.
    let unfinished = eva_unfinished_state(eva);
    if wanted.eva
        && (check_step_failed(reload)
            || check_step_failed(eva)
            || check_step_failed(eva_alarms)
            || unfinished.is_some())
    {
        let error = eva
            .get("error")
            .or_else(|| eva_alarms.get("error"))
            .or_else(|| reload.get("error"))
            .cloned()
            .or_else(|| unfinished.map(|state| json!(format!("EVA computation state is {state:?}, not \"computed\""))))
            .unwrap_or_else(|| json!(null));
        incomplete.push(json!({
            "code": incomplete_code::EVA_NOT_RUN,
            "reason": "EVA did not complete, so eva_alarms is not proof of no alarms.",
            "error": error,
        }));
    }
    if wanted.wp {
        if super::wpcli::is_isolated_wp_run(wp) {
            incomplete.push(isolated_wp_gap(wp));
        } else if check_step_failed(reload) || check_step_failed(wp) || check_step_failed(wp_goals) {
            incomplete.push(json!({
                "code": incomplete_code::WP_NOT_RUN,
                "reason": "WP did not complete, so wp_goals is not proof of no goals.",
                "error": wp.get("error").or_else(|| wp_goals.get("error")).or_else(|| reload.get("error")).cloned().unwrap_or_else(|| json!(null)),
            }));
        } else if wp.get("drained").and_then(|value| value.as_bool()) != Some(true) {
            // A goal WP has not finished is a goal "fetchGoals" may not list at
            // all, so the absence of a failure here proves nothing about it.
            incomplete.push(json!({
                "code": incomplete_code::WP_STILL_RUNNING,
                "reason": "WP was still working when its goals were read, so wp_goals may be missing goals entirely.",
                "todo": wp.get("todo").cloned().unwrap_or_else(|| json!(null)),
                "active": wp.get("active").cloned().unwrap_or_else(|| json!(null)),
            }));
        }
    }
}

fn isolated_wp_gap(wp: &serde_json::Value) -> serde_json::Value {
    let attempts = wp["wp_attempts"].as_array().map(Vec::as_slice).unwrap_or_default();
    let mut attempt_counts = Vec::new();
    for attempt in attempts.iter().filter(|attempt| attempt["success"] == true) {
        let counts = attempt["proved_goals"].as_u64().zip(attempt["total_goals"].as_u64());
        let open = counts.and_then(|(proved, total)| total.checked_sub(proved));
        attempt_counts.push(json!({
            "prover": attempt["prover"],
            "proved_goals": attempt["proved_goals"],
            "total_goals": attempt["total_goals"],
            "open_goals": open,
        }));
    }
    let completed = attempt_counts.len();
    if completed == 0 {
        return json!({
            "code": incomplete_code::WP_NOT_RUN,
            "error": "No isolated WP attempt exited successfully. See wp.wp_attempts for the exit statuses.",
            "reason": "WP did not complete in any isolated attempt."
        });
    }
    json!({
        "code": incomplete_code::WP_ISOLATED_GOALS_UNAVAILABLE,
        "reason": "Isolated WP completed. Each attempt supplies aggregate counts when available. Per-goal results and dependencies are unavailable.",
        "completed_attempts": completed,
        "failed_attempts": attempts.len() - completed,
        "attempt_counts": attempt_counts,
    })
}

/// The edit that closes a gap, for the codes where the shape is known.
///
/// Separate from `reason`, which says what is missing. A reader who has just
/// been told a lemma is undischarged still has to know that no SMT prover will
/// find the induction, and that waiting longer is not the fix. Codes whose
/// remedy depends on the program say nothing here rather than guess.
pub fn gap_guidance(code: &str) -> serde_json::Value {
    let guidance = match code {
        incomplete_code::LEMMA_NOT_PROVED => {
            "An SMT prover does not do induction, so a lemma over a recursive logic function or an \
             inductive predicate will not close by raising the timeout. First write it as a lemma \
             function, a ghost C function whose contract is the lemma and whose loop or recursion \
             is the induction, which inject_all_annotations takes as ghost_lemma_function: WP's \
             loop machinery then does the step SMT cannot. Only if that cannot express it, use \
             the Wp.induction tactic through -wp-tactic, or split the lemma into ones the prover \
             can chain. Until one lands, WP hands this lemma to every goal in scope as a \
             hypothesis, so any valid goal may rest on it, and a goal count that drops once a \
             false lemma is removed is the correct outcome."
        }
        incomplete_code::ASSUMED_VALID => {
            "This property is recorded valid by assumption, not by proof. WP uses it as a \
             hypothesis everywhere without ever checking it, so one false axiom proves every \
             goal in scope. Prefer a recursive logic definition with proved lemmas and remove \
             the axiom, but WP never checks that a recursion terminates either: give it a \
             decreasing argument and a base case, because one that does not terminate is the \
             same inconsistency under another name, and check lists it under \
             assumed_definitions. If the assumption is deliberate, say so where a reader will \
             see it, and run check with smoke: true: an inconsistent axiom set can show up \
             there as SMOKE_TEST_FAILED, though only when a smoke goal mentions its symbols."
        }
        incomplete_code::PROPERTY_DEAD => {
            "EVA proved this code unreachable, so proving anything about it constrains no run. \
             Either the guard that makes it unreachable is wrong, or the code is dead and should \
             go. Do not strengthen the annotation: a property of unreachable code is vacuous \
             whatever it says."
        }
        incomplete_code::PROPERTY_VACUOUS => {
            "Frama-C discharged this property only because the path reaching it carries a \
             contradictory hypothesis, so the proof holds over no execution. This is not dead \
             code: the statement is reachable, and an earlier instance of the same property in \
             the function did not prove, which is what makes the later valid status suspect. \
             Prove that earlier instance, or find the requires that excludes the path, before \
             reading this one as evidence."
        }
        incomplete_code::PROPERTY_INCONSISTENT => {
            "Two emitters ruled opposite ways on this property, so the consolidated verdict cannot \
             be trusted in either direction. Find the disagreement before writing any annotation \
             that rests on it; a contract built on an inconsistent property proves nothing."
        }
        incomplete_code::INDIRECT_CALL_UNRESOLVED => {
            "Two annotations close this, and one alone does not. Name the callee set at the call \
             site, as in a calls clause listing every function the pointer may hold, which stops \
             WP assuming it can reach anything including the caller itself. Then constrain the \
             pointer in the function's own contract, because the calls clause leaves a goal \
             proving the pointer really holds one of those functions and nothing has said so yet. \
             Raising the prover timeout closes neither: the open goals are unprovable rather than \
             slow."
        }
        incomplete_code::WP_MEMORY_MODEL_UNCHECKED => {
            "This is not a finding about the code; it is the absence of one. The separate run that \
             reads WP's memory-model hypotheses did not complete, so whether the proof rests on an \
             unstated separation is unknown rather than answered. Check that the loaded sources \
             still exist and that the memory model this run used is one the command-line Frama-C \
             accepts, then run check again."
        }
        incomplete_code::WP_MEMORY_MODEL_HYPOTHESIS => {
            "WP's memory model needed these separations and assumed them; no goal in this run \
             checks one. Put each clause into the function's own requires, which turns it into an \
             obligation every caller has to discharge. Leave it out and the proof holds only for \
             callers that happen to keep the locations apart, which nothing here verifies: a \
             caller passing the address of the global the function also writes proves too, and \
             is wrong at run time."
        }
        incomplete_code::WP_VERIFICATION_SKIPPED => {
            "WP refused this function outright and generated no goal for its contract, so nothing \
             here was proved about it, whatever the goal count says. A non-natural loop is a goto \
             back-edge or a jump into a loop: rewrite it as while, for or do-while. A recursive \
             entry point is real recursion reached from the entry function, which needs a \
             non-recursive wrapper."
        }
        incomplete_code::RTE_GUARANTEED => {
            "Inspect reachability at each reported location. Fix reachable operations or remove \
             dead branches where possible. Frama-C settled these assertions before WP scheduled \
             its goals, so even a complete WP goal count cannot settle reachability."
        }
        incomplete_code::RTE_DIAGNOSTICS_UNAVAILABLE => {
            "The proof run could not read the RTE evidence for its selected scope. Check the \
             Frama-C attempt results or use self_check to check the ast-utils installation."
        }
        incomplete_code::WP_ANNOTATION_SKIPPED => {
            "WP discarded this annotation without proving or using it, and the goals around it \
             still report valid. A statement contract has to become a function with its own \
             contract; a statement-level invariant has to become a loop invariant or an assert at \
             that point."
        }
        incomplete_code::WP_UNSOUND_ENCODING => {
            "WP warned that its encoding of this construct can prove things that are false, and a \
             goal reported valid under it is not evidence. For bit-fields, use a full-width field with explicit range checks. For union access, do not state \
             properties across members: use a tagged struct, or keep the union in unverified \
             code. For a logic function declared without a definition, give it a body or an \
             explicit reads clause, because reads nothing makes every frame property about it \
             hold vacuously."
        }
        incomplete_code::WP_ALLOCATION_EVIDENCE_UNAVAILABLE => {
            "The proof could not audit all allocation clauses in scope. Check the property table \
             and the selected function's callees, including unresolved indirect calls."
        }
        incomplete_code::WP_ALLOCATION_UNMODELED => {
            "WP does not model allocation here: it either printed that allocation, \
             initialization and danglingness are not implemented (\\fresh, \\freeable, \
             \\allocable), or that an allocates/frees clause is unsupported, or the property \
             table holds an allocates/frees clause WP generated no goal for. A goal reported \
             valid or an assumption derived from such a predicate or clause is not evidence \
             about the allocator. Take a caller-supplied buffer in the verified code and keep \
             allocation in the shell, or validate the allocator separately. Absence of this \
             code on a Frama-C that prints nothing is not evidence of support: 33.0 drops an \
             explicit allocates or frees clause silently."
        }
        incomplete_code::GENERATED_CALLEE_SPEC => {
            "This callee has neither code nor a specification, so the kernel invented one: it \
             terminates, never exits, and assigns only through its pointer parameters, never a \
             global. Every caller's proof rests on that guess. Write the callee's real contract, \
             at least assigns, terminates and exits, in the header callers include. A \
             __builtin_ callee has no such header: load with builtin_models: true for \
             __builtin_unreachable, __builtin_trap, clz, ctz and popcount, or force-include a \
             header of your own that declares the builtin with a contract."
        }
        incomplete_code::REACHABILITY_PROPERTY_UNENCODED => {
            "This program states its property the SV-COMP way, as a call that must never be \
             reached, and no annotation turns that call into an obligation. WP proves what is \
             annotated, so nothing here checks the property: with the assert made false the \
             same file still proves every goal it has. Give the error function \
             \"requires \\false;\" and the assert function \"requires cond != 0;\" over its \
             own parameter, so every reachable call site becomes a goal, then check again."
        }
        incomplete_code::CONCURRENT_PROGRAM => {
            "This program starts threads, and EVA and WP both analyze it as one sequential \
             execution. Frama-C's thread-creation stub never calls the start routine, so EVA \
             from main does not analyze the thread bodies at all, and neither analysis sees \
             another thread write a shared location between two statements. Run \
             analyze_concurrency for race and deadlock candidates, protect or rule out each \
             one, and report this result as holding for each thread run alone."
        }
        incomplete_code::COMPILE_FLAGS_DROPPED => {
            "The compilation database builds this code with flags Frama-C does not import, so \
             the analyzed program is not the compiled one. Map each flag to what this server \
             can set: char signedness, data model, ABI and layout flags to a machdep that \
             matches the build (gcc_x86_32 for -m32, or a YAML machdep with char_is_unsigned \
             for -funsigned-char); for -fwrapv or -fno-strict-overflow, the signed-overflow \
             goals RTE reports are about behavior the build defines, so judge them as \
             intended wraparound rather than bugs."
        }
        incomplete_code::PINNED_PROPERTY_MISSING => {
            "A property the caller pinned is no longer in the program in the form it was \
             pinned. If it was edited, weakened or deleted, put it back as written: the pin \
             is the statement of what was asked for, and everything else is scaffolding. If \
             only its spelling changed, pin the new spelling deliberately."
        }
        incomplete_code::PINNED_PROPERTY_NOT_PROVED => {
            "A pinned property is present and not proved. Work on the scaffolding around it, \
             the requires, the loop invariants and the callee contracts, and leave the \
             property itself alone."
        }
        incomplete_code::CONTRACT_DECORATIVE => {
            "A stub body proves every postcondition of this contract, so proving the real body \
             says nothing the stub does not. Strengthen the ensures until the stub named here \
             fails it: relate \\result to the inputs, and state what changes in every location \
             the function assigns."
        }
        incomplete_code::WP_WEAKENED_MODEL => {
            "This run used a WP model selector that departs from C semantics, so a goal proved \
             here may be false for the compiled program. +cast allows unsafe pointer casts, +nat \
             treats machine integers as unbounded, and +real treats floating point as exact \
             reals. Prove under the default Typed+nocast, or report the result as holding only \
             under the named selectors."
        }
        incomplete_code::SMOKE_TEST_FAILED => {
            "WP proved a smoke goal, so something in scope is unreachable or contradictory and the \
             goals around it prove for the wrong reason. by_kind says which, read off WP's report \
             because the console shortens the goal name: contract_vacuous means no state \
             satisfies the precondition, so every theorem about the function is vacuous; \
             unreachable_code means a statement, loop body or call no execution reaches, and \
             the theorem may still stand. Fix the specification or the code, never the smoke \
             test."
        }
        incomplete_code::RTE_REDUCED => {
            "This load checked runtime errors without unsigned wraparound and narrowing, because \
             it was loaded with rte_unsigned: false. That is right for code whose idioms wrap by \
             design, such as a countdown loop over an unsigned counter or a byte read through a \
             char conversion, and nothing else catches a real unsigned bug there. Say which \
             idiom forced it where the result is reported, and load without it everywhere else."
        }
        incomplete_code::WP_GOALS_CHANGED_UNDER_CHECK => {
            "The goal table changed between this check's proof run and the read of its goals, so \
             the goals reported are not the ones the run produced. Another call on the same \
             session reloaded the project or ran WP in that window. Nothing here describes one \
             run, so no part of it is evidence; run check again on a quiet session."
        }
        incomplete_code::WP_MESSAGES_TRUNCATED => {
            "The analyzer's message stream could not be read to the end, and four of the gates \
             above are derived from it alone: a skipped function, a dropped annotation, an \
             unsound encoding and an invented callee contract are all reported by message and by \
             nothing else. So this run cannot tell a clean message stream from one it failed to \
             read, and the goals it did prove stand only as far as that. Run check again; if it \
             repeats, the analyzer is not answering and nothing here is evidence."
        }
        incomplete_code::CHECK_NARROWED_BY_PROP => {
            "This check ran WP under a prop filter, so it proved the selected properties and never \
             attempted the rest. It is not a verdict about the function or the file, whatever the \
             goals it did prove came back as, and it cannot be proved for that reason alone. Use \
             it to iterate on one property, then run check without prop before believing anything \
             about the whole."
        }
        incomplete_code::SMOKE_TEST_UNCHECKED => {
            "Smoke tests were requested and did not run, so whether the specification is vacuous \
             is unknown rather than answered. The entry's reason says why; run check again once it \
             is resolved."
        }
        _ => return serde_json::Value::Null,
    };
    json!(guidance)
}

/// The smoke probe's findings, when the caller asked for smoke tests.
///
/// Nothing when they were not requested: check runs no smoke probe by default,
/// and an absent probe is then the expected state rather than a gap.
pub fn smoke_test_gaps(requested: bool, wp: &serde_json::Value) -> Vec<serde_json::Value> {
    if !requested {
        return Vec::new();
    }
    let probe = wp.get("smoke_probe");
    let Some(probe) =
        probe.filter(|probe| probe.get("ran").and_then(serde_json::Value::as_bool) == Some(true))
    else {
        let reason = probe
            .and_then(|probe| probe.get("reason"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("WP did not complete, so no smoke probe ran");
        return vec![json!({
            "code": incomplete_code::SMOKE_TEST_UNCHECKED,
            "reason": reason,
        })];
    };
    let failed = probe
        .get("failed")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let passed = probe.get("passed").and_then(serde_json::Value::as_u64);
    let total = probe.get("total").and_then(serde_json::Value::as_u64);

    // The summary is the count and the goal lines are the names. Either one
    // saying a smoke goal was proved is enough, so a reworded goal line cannot
    // hide a failure the summary still counts.
    //
    // The summary's own arithmetic, total minus passed, rather than one per
    // summary that disagrees: WP prints a "[Failed] (Doomed)" line for some
    // smoke goals and not for others, measured at 0 / 2 with one name, so
    // counting the names alone said one where two were proved.
    let summary_failed = match (passed, total) {
        (Some(passed), Some(total)) if passed < total => (total - passed) as usize,
        _ => 0,
    };

    // A probe that ran and printed no summary answered nothing, and silence
    // here would read as "every smoke test passed". WP prints no "Smoke Tests:"
    // line at all when it generates no smoke goal, which happens for a scope
    // with no requires, no branch, no loop and no call: measured on Frama-C 33,
    // "Proved goals: 4 / 4" and no smoke line, and the same for a scope whose
    // axiomatic carries "0 == 1", which is exactly what smoke tests exist to
    // catch. parse_smoke_output leaves passed and total null rather than zero
    // for this reason, so the null is reported rather than rounded down.
    if total.is_none() {
        return vec![json!({
            "code": incomplete_code::SMOKE_TEST_UNCHECKED,
            "reason": "The smoke probe ran and WP printed no smoke summary, so no smoke goal was \
                       generated and whether the specification is vacuous is unanswered.",
        })];
    }
    if failed.is_empty() && summary_failed == 0 {
        return Vec::new();
    }
    let mut gap = json!({
        "code": incomplete_code::SMOKE_TEST_FAILED,
        "reason": format!(
            "WP proved {} smoke goal(s), so part of what was proved holds over no execution.",
            failed.len().max(summary_failed)
        ),
        "failed": failed,
        "passed": passed,
        "total": total,
    });

    // Split by kind when the probe read the JSON report, because the two halves
    // need different repairs: a precondition that can never hold makes the
    // whole contract vacuous, while an unreachable statement leaves the theorem
    // standing and only that statement unexercised. Absent rather than empty
    // when the report could not be read, so "no kinds" never reads as "none of
    // either".
    if let Some(detail) = probe.get("failed_detail").and_then(serde_json::Value::as_array) {
        let count = |kind: &str| detail.iter().filter(|d| d["kind"] == kind).count();
        gap["by_kind"] = json!({
            "contract_vacuous": count("contract_vacuous"),
            "unreachable_code": count("unreachable_code"),
            "unclassified": count("unclassified"),
        });
        gap["failed_detail"] = json!(detail);
    }
    vec![gap]
}

/// The selectors in a WP model string that give up C semantics.
///
/// From frama-c -wp-h on 33.0: "+cast" is described as unsafe pointer casts,
/// "+nat" as natural rather than machine integers, "+real" as real rather than
/// IEEE floating-point arithmetic. acsl-skills' memory-models reference names
/// the same three as proofs about something other than the compiled program.
/// "+int", "+float" and "+nocast" are the sound counterparts and are not
/// reported. -wp-weak-int-model is the fourth such setting, and no path in
/// this server passes it.
pub fn weakening_model_selectors(model: Option<&str>) -> Vec<String> {
    let Some(model) = model else {
        return Vec::new();
    };
    model

        // A model may name alternatives, for example Typed+cast,Bytes. The
        // modifiers belong to each alternative, not just the first whole
        // string, so split the alternatives before looking for '+' selectors.
        .split(',')
        .flat_map(|alternative| alternative.split('+').skip(1))
        .map(|selector| selector.trim().to_ascii_lowercase())
        .filter(|selector| matches!(selector.as_str(), "cast" | "nat" | "real"))
        .map(|selector| format!("+{selector}"))
        .collect()
}

/// The WP and kernel messages of one check call that mean part of the work was
/// skipped, dropped, or encoded unsoundly, as incomplete[] entries.
///
/// check's verdict is "incomplete[] is empty", and before these codes every one
/// of the following answered proved with nothing in incomplete[], the evidence
/// sitting in messages[] alone. Measured on Frama-C 33.0: a statement contract
/// and a statement-level invariant were dropped, a union written through one
/// member proved a false property of another, an undefined labelled logic
/// function proved a false frame property, and check scoped to a function that
/// has callers got no goal for its false postcondition. acsl-skills' wp.sh
/// greps for the same strings, which is where the list comes from.
///
/// Matched on the text WP 33.0 prints. A rewording fails open, which is why
/// each one has a fixture test.
pub fn wp_message_gaps(
    messages: &[serde_json::Value],
    model: Option<&str>,
) -> Vec<serde_json::Value> {
    // One entry per code and message text, with every place it was printed. WP
    // repeats the union warning at each access, and an entry per access grows
    // the payload with the program rather than with the findings.
    let mut gaps: Vec<serde_json::Value> = Vec::new();
    for message in messages {
        let field = |name: &str| {
            message
                .get(name)
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
        };
        let text = field("message");
        let (plugin, kind) = (field("plugin"), field("kind"));
        let code = if plugin == "wp"
            && kind.eq_ignore_ascii_case("error")
            && text.contains("skipped verification")
        {
            incomplete_code::WP_VERIFICATION_SKIPPED
        } else if plugin == "wp" && text.contains("not yet supported (skipped)") {
            incomplete_code::WP_ANNOTATION_SKIPPED
        } else if plugin == "wp"
            && (text.contains("might be unsound") || text.contains("interpreted as reads nothing"))
        {
            incomplete_code::WP_UNSOUND_ENCODING
        } else if plugin == "wp" && is_allocation_unmodeled_text(text) {
            incomplete_code::WP_ALLOCATION_UNMODELED
        } else if plugin == "kernel"
            && field("category") == "annot:missing-spec"
            && text.contains("Neither code nor specification for function")
        {
            incomplete_code::GENERATED_CALLEE_SPEC
        } else {
            continue;
        };
        let source = message
            .get("source")
            .cloned()
            .filter(|source| !source.is_null());
        let first_line = text.lines().next().unwrap_or_default();
        let existing = gaps
            .iter_mut()
            .find(|gap| gap["code"] == code && gap["reason"] == first_line);
        let gap = match existing {
            Some(gap) => gap,
            None => {
                gaps.push(json!({
                    "code": code,
                    "reason": first_line,
                    "message": text,
                    "locations": [],
                }));
                gaps.last_mut().expect("just pushed")
            }
        };
        if let (Some(source), Some(locations)) = (source, gap["locations"].as_array_mut()) {
            if !locations.contains(&source) {
                locations.push(source);
            }
        }
    }
    let weakenings = weakening_model_selectors(model);
    if !weakenings.is_empty() {
        gaps.push(json!({
            "code": incomplete_code::WP_WEAKENED_MODEL,
            "reason": format!(
                "This run's memory model uses {}, which departs from C semantics.",
                weakenings.join(", ")
            ),
            "model": model,
            "selectors": weakenings,
        }));
    }
    gaps
}

/// A guaranteed alarm can be absent from WP's goal table. Keep the finding
/// even if the attempt that printed it later failed.
pub(crate) fn rte_diagnostic_gap(
    mut findings: Vec<serde_json::Value>,
    unavailable: Option<String>,
) -> Option<serde_json::Value> {
    if findings.is_empty() {
        return unavailable.map(|reason| json!({
            "code": incomplete_code::RTE_DIAGNOSTICS_UNAVAILABLE,
            "reason": reason,
        }));
    }
    findings.sort_by_cached_key(serde_json::Value::to_string);
    findings.dedup();
    let finding_count = findings.len();
    Some(json!({
        "code": incomplete_code::RTE_GUARANTEED,
        "reason": "Frama-C settled an RTE assertion as false if reached before WP scheduled its goals.",
        "finding_count": finding_count,
        "findings": findings.into_iter().take(20).collect::<Vec<_>>(),
        "unavailable_reason": unavailable,
    }))
}

pub(crate) fn allocation_evidence_unavailable(reason: impl Into<String>) -> serde_json::Value {
    json!({
        "code": incomplete_code::WP_ALLOCATION_EVIDENCE_UNAVAILABLE,
        "reason": reason.into(),
    })
}

/// WP's own wording for an allocation feature it does not model.
///
/// Measured: 32.1 and 33.0 print the first for \fresh, \freeable and
/// \allocable; 34.0 beta prints it too and adds the two clause texts. The
/// clause wordings differ in order and one carries "(skipped)", so both are
/// listed rather than matched loosely. "\aligned not yet implemented" is a
/// different feature and is deliberately not taken here.
fn is_allocation_unmodeled_text(text: &str) -> bool {
    [
        "Allocation, initialization and danglingness not yet implemented",
        "Unsupported allocates/frees clause",
        "Unsupported frees/allocates clause",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// Structural evidence for allocates/frees clauses WP dropped without a word.
///
/// Measured on Frama-C 33.0: an explicit allocates or frees clause on a
/// function produced no warning and no goal, and the property table held it as
/// kind "allocates" (frees clauses share the kind), so a run proved 6 of 6
/// around it. Only the table shows it, which is what this reads. Fires on rows
/// outside the libc, which carries such clauses on malloc and free in every
/// program. A scoped check supplies the target and its direct callees.
///
/// A row establishes that the program declares a clause. The measured WP
/// versions do not create a goal for these clauses.
pub fn allocation_clause_gaps(
    properties: &[serde_json::Value],
    scope_markers: Option<&[&str]>,
) -> Vec<serde_json::Value> {
    const SAMPLE: usize = 20;
    let rows: Vec<&serde_json::Value> = properties
        .iter()
        .filter(|row| row["kind"] == "allocates")
        .filter(|row| row["from_libc"].as_bool() != Some(true))
        .filter(|row| scope_markers.is_none_or(|markers| {
            row["scope"].as_str().is_some_and(|scope| markers.contains(&scope))
        }))
        .collect();
    if rows.is_empty() {
        return Vec::new();
    }
    let clauses: Vec<serde_json::Value> = rows
        .iter()
        .take(SAMPLE)
        .map(|row| {
            json!({
                "clause": row["descr"],
                "status": row["status"],
                "source": row["source"],
            })
        })
        .collect();
    vec![json!({
        "code": incomplete_code::WP_ALLOCATION_UNMODELED,
        "reason": "The program states allocates/frees clauses, and WP generates no obligation \
                   for them: this Frama-C may drop an allocates or frees clause without any \
                   warning, so nothing here checks them.",
        "evidence": "property_table",
        "clause_count": rows.len(),
        "clauses": clauses,
    })]
}

/// The probe entries that name a function and the separations WP assumed for
/// it, as opposed to the parser's sentinel for a keyed warning whose wording it
/// could not read.
///
/// The sentinel carries a null function, an empty clause list and a count. It
/// is evidence that WP said something, which is why the parser keeps it rather
/// than dropping it, and it is not evidence of any particular separation. Told
/// apart here so one is not reported as the other.
fn parsed_hypothesis_entries(probe: &serde_json::Value) -> Vec<serde_json::Value> {
    hypothesis_entries(probe)
        .iter()
        .filter(|entry| entry.get("function").is_some_and(|name| !name.is_null()))
        .cloned()
        .collect()
}

/// How many keyed memory-model warnings the parser could not read.
fn unparsed_hypothesis_warnings(probe: &serde_json::Value) -> u64 {
    hypothesis_entries(probe)
        .iter()
        .filter_map(|entry| {
            entry
                .get("unparsed_warning_count")
                .and_then(serde_json::Value::as_u64)
        })
        .sum()
}

/// Whether any entry names a function, without building the list to find out.
fn has_parsed_hypothesis_entry(probe: &serde_json::Value) -> bool {
    hypothesis_entries(probe)
        .iter()
        .any(|entry| entry.get("function").is_some_and(|name| !name.is_null()))
}

fn hypothesis_entries(probe: &serde_json::Value) -> &[serde_json::Value] {
    const NONE: &[serde_json::Value] = &[];
    probe
        .get("hypotheses")
        .and_then(serde_json::Value::as_array)
        .map_or(NONE, Vec::as_slice)
}

/// The hypotheses WP assumed about the memory model, as an incomplete[] entry.
///
/// A memory-model hypothesis is worst exactly when every goal is valid, so
/// unlike WP_BACKEND_ANOMALY there is no "left something unjudged" test to
/// gate on: a run with nothing unproved is the run this has to fire on.
///
/// One aggregate entry rather than one per function. The hypothesis is a
/// property of the model this run used and a reader needs the list once, while
/// an entry per function would grow with the program inside the payload that
/// already has a size problem. The sample is bounded for the same reason and
/// the untruncated count travels with it.
pub fn memory_model_hypothesis_gap(probe: &serde_json::Value) -> Option<serde_json::Value> {
    // Twenty functions is already more than a reader acts on in one sitting,
    // and the count below says how many there were.
    const HYPOTHESIS_SAMPLE: usize = 20;

    // A probe that did not run has not shown that the run assumed nothing, so
    // it produces no entry here and says why on the payload instead. The
    // reasons are the probe's, not this function's: no WP, no project, a
    // Frama-C that would not start, a timeout.
    if probe.get("ran").and_then(|ran| ran.as_bool()) != Some(true) {
        return None;
    }

    // The parsed entries only. A keyed warning this server could not read is a
    // sentinel with a null function and no clauses, and counting it here would
    // report a separation nobody read as one WP assumed, under a reason that
    // tells the caller to write requires clauses it has no text for. That case
    // is memory_model_unchecked_gap's, which says the hypotheses are unknown.
    let mut sample = parsed_hypothesis_entries(probe);
    if sample.is_empty() {
        return None;
    }
    let total = sample.len();
    sample.truncate(HYPOTHESIS_SAMPLE);
    let unparsed = unparsed_hypothesis_warnings(probe);
    Some(json!({
        "code": incomplete_code::WP_MEMORY_MODEL_HYPOTHESIS,
        "reason": "WP's memory model assumed these separations to discharge this run's goals, and \
                   emitted no obligation for any of them. A goal reported valid here is valid only \
                   for callers that satisfy them.",
        "function_count": total,
        "functions": sample,
        "functions_truncated": total > HYPOTHESIS_SAMPLE,

        // Beside the parsed ones rather than mixed into them: WP printed this
        // many more that the parser could not read, so the list above is
        // incomplete in a way the count alone would not show.
        "unparsed_warning_count": unparsed,

        // Where the answer came from, because it is not where a reader of the
        // rest of this payload would look. The socket never carries these.
        //
        // The producer's own word for it. Every producer sets the key, so there
        // is no default here to go stale. See PROBE_READ_FROM_*.
        "read_from": probe.get("read_from").cloned().unwrap_or(serde_json::Value::Null),
    }))
}

/// Where a probe's hypotheses were read, in the producer's own words.
///
/// Two producers answer the same question by different means, and the reader
/// used to paper over that with a default: run_wp and the sandbox spawn a
/// frama-c with provers off over the printed AST, while the isolated CLI retry
/// reads the warning out of output it already had, from runs that did have
/// provers and from no extra process at all. Defaulting described the retry as
/// a run that never happened, so each producer states its own.
///
/// Set by every producer that read anything, which is every arm that reaches
/// frama-c. probe_absent below carries no such key, because a probe that never
/// started read from nowhere; only memory_model_hypothesis_gap looks, and it
/// looks only at a probe whose ran flag is true.
pub const PROBE_READ_FROM_SEPARATE_RUN: &str = "a separate frama-c run with provers off";
pub const PROBE_READ_FROM_RETRY_OUTPUT: &str = "the isolated retry's own captured output";

/// The shape every producer writes when the probe did not read anything.
///
/// Twelve sites spelled this literal before it had a name, across three
/// modules, and the readers below guess nothing: a producer that omitted
/// "hypotheses" or spelled "ran" differently was invisible until a gap reader
/// silently dropped it. eva_config_absent is the same idiom for the same
/// reason one module over.
///
/// nothing_was_proved is the flag rather than the sentence. The reader used to
/// suppress its gap by comparing the reason against a list of exact strings,
/// which coupled two modules through prose: a typo on either side turned a run
/// that proved nothing into a report that goals were proved under unread
/// assumptions, and the list was already missing the fourth such reason. The
/// producer knows which case it is in, so it says so.
pub fn probe_absent(reason: impl Into<String>, nothing_was_proved: bool) -> serde_json::Value {
    json!({
        "ran": false,
        "reason": reason.into(),
        "nothing_was_proved": nothing_was_proved,
        "hypotheses": [],
    })
}

/// A WP run whose memory-model assumptions nobody could read.
///
/// The other half of the entry above, and the half that matters more. WP
/// proving every goal while the probe failed is a proof whose assumptions are
/// unknown, and an empty hypothesis list would report it as a proof that
/// assumed nothing. The two are told apart here rather than left to a reader
/// noticing which fields the probe payload carries.
///
/// Silent when the caller wanted no WP, because there is then no proof for an
/// assumption to own and every EVA-only check would otherwise carry this.
pub fn memory_model_unchecked_gap(
    probe: &serde_json::Value,
    wanted: WantedAnalyses,
) -> Option<serde_json::Value> {
    if !wanted.wp {
        return None;
    }

    // A probe that ran and parsed nothing is the other half of the split
    // memory_model_hypothesis_gap makes. WP printed keyed memory-model warnings
    // whose wording this server does not read, so the separations it assumed
    // are unknown rather than absent, which is exactly what this code says.
    // Silent when something did parse, because the entry above then carries the
    // unread count beside the clauses it did read.
    if probe.get("ran").and_then(|ran| ran.as_bool()) == Some(true) {
        let unparsed = unparsed_hypothesis_warnings(probe);
        if unparsed == 0 || has_parsed_hypothesis_entry(probe) {
            return None;
        }
        return Some(json!({
            "code": incomplete_code::WP_MEMORY_MODEL_UNCHECKED,
            "reason": format!(
                "WP printed {unparsed} memory-model hypothesis warning(s) whose wording this \
                 server could not parse, so the separations it assumed are unknown rather than \
                 absent. A goal reported valid here is not evidence that the model assumed \
                 nothing."
            ),
            "probe_reason": "the probe ran and could not parse what WP printed",
            "unparsed_warning_count": unparsed,
            "exit_code": probe.get("exit_code").cloned().unwrap_or_else(|| json!(null)),
        }));
    }

    // A probe skipped because WP itself did not run is not a second gap: the
    // run already carries WP_NOT_RUN, and reporting both would say twice that
    // nothing was proved. A run whose every target was a bare declaration is
    // the same case reached differently: WP had no body to prove, so there is
    // no proof for an unread assumption to undermine, and the sentence below
    // would say goals were proved when none were. So is a failed reload.
    //
    // Read off the flag the producer set rather than off its prose. See
    // probe_absent.
    let reason = probe.get("reason").and_then(|value| value.as_str())?;
    if probe
        .get("nothing_was_proved")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }
    Some(json!({
        "code": incomplete_code::WP_MEMORY_MODEL_UNCHECKED,

        // Says the hypotheses are unknown rather than that goals were proved
        // under them. Not every producer that reaches here proved anything: the
        // isolated CLI retry reports ran:false when no attempt exited 0, and
        // frama-c exits 0 with unproved goals, so a nonzero exit on every
        // attempt is a run that errored rather than one that proved. Claiming a
        // proof there is the false statement this payload exists to avoid, and
        // the sentence below is true in both cases.
        "reason": format!(
            "WP's memory-model hypotheses are unknown for this run: the probe could not read \
             them ({reason}). A goal reported valid here is not evidence that the model \
             assumed nothing."
        ),
        "probe_reason": reason,
        "exit_code": probe.get("exit_code").cloned().unwrap_or_else(|| json!(null)),
    }))
}

/// Gaps carried by rows of the property table itself, which is where EVA
/// alarms and every consolidated verdict live.
fn property_row_gaps<'a>(
    incomplete: &mut Vec<serde_json::Value>,
    rows: impl IntoIterator<Item = &'a serde_json::Value>,
    wp_goals: &serde_json::Value,
    audit_lemmas: bool,
) {
    // An undischarged runtime-error alarm is as much of a gap as a non-valid WP
    // goal, and `check` used to report "proved" over one.
    //
    // Only RTE assertions count. The alarms want returns the whole kernel
    // property table, so contract clauses (requires, ensures, behavior) arrive
    // in the same array. Those are judged by the WP goal loop below, and
    // flagging them here would both duplicate that and report the not yet
    // proved state of a snapshot taken before WP ran.
    //
    // The status filter matches first_alarm_next_call through
    // alarm_is_undischarged, so anything reported here also gets a recommended
    // next call. That excludes `noresult`, which is Frama-C's never_tried
    // rather than a failure.
    for alarm in rows {
        // Both findings describe the same property row, so they carry the
        // same fields and only the code and reason differ.
        let (code, reason) = if property_is_inconsistent(alarm) {
            (
                incomplete_code::PROPERTY_INCONSISTENT,
                "Frama-C consolidated contradictory statuses for this property, so the verdict cannot be trusted in either direction.",
            )
        } else if alarm_is_undischarged(alarm) {
            (
                incomplete_code::ALARM_NOT_VALID,
                "EVA reported a runtime-error alarm it could not discharge.",
            )
        } else if property_is_disproved_reachability(alarm) {
            (
                incomplete_code::PROPERTY_DEAD,
                "EVA proved this code unreachable, so nothing proved about it constrains a run.",
            )
        } else if audit_lemmas && property_is_unproved_lemma(alarm, wp_goals) {
            (
                incomplete_code::LEMMA_NOT_PROVED,
                "WP assumes every lemma while discharging other goals, so an undischarged one makes the proofs around it worthless.",
            )
        } else if property_is_disproved(alarm, wp_goals) {
            (
                incomplete_code::PROPERTY_DISPROVED,
                "Frama-C disproved this property, and WP emits no goal for a property that already carries a status, so nothing downstream reports it.",
            )
        } else if property_is_assumed_valid(alarm) {
            (
                incomplete_code::ASSUMED_VALID,
                "Frama-C recorded this property as valid by external assumption rather than by proof. WP uses it as a hypothesis everywhere without ever checking it.",
            )
        } else {
            continue;
        };
        incomplete.push(json!({
            "code": code,
            "reason": reason,
            "property": value_marker(alarm).map(|m| json!(m)).unwrap_or_else(|| json!(null)),
            "descr": alarm.get("descr").cloned().unwrap_or_else(|| json!(null)),
            "source_location": alarm.get("source_location").cloned().unwrap_or_else(|| json!(null)),
            "status": property_normalized_status(alarm),
        }));
    }
}

/// The trusted base of a run that did not request EVA.
///
/// check reads the property table only through eva_alarms, which is null
/// when EVA was not requested, so want ["wp"] judged no axiom and no lemma at
/// all: a file whose bridge between C bit operators and integer arithmetic
/// was a set of axioms reported nothing in incomplete[] for them, while the same
/// file checked with EVA reported each as ASSUMED_VALID. The table is a
/// property of the loaded project, not of EVA, so every row that decides what
/// WP is allowed to assume, or that carries a status WP will not revisit
/// (disproved, inconsistent, an unproved lemma), is judged from it whichever
/// analyses ran. Undischarged runtime-error rows are left out: the WP goal loop
/// already reports those, and including them would count each one twice.
pub fn unreviewed_assumption_gaps(
    table: &serde_json::Value,
    wp_goals: &serde_json::Value,
    audit_lemmas: bool,
) -> Vec<serde_json::Value> {
    let rows = table
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| property_is_inconsistent(row) || !alarm_is_undischarged(row));
    let mut gaps = Vec::new();
    property_row_gaps(&mut gaps, rows, wp_goals, audit_lemmas);
    gaps
}

/// The guidance for the codes an incomplete[] actually carries, keyed by code.
///
/// gap_guidance is a pure function of the code, so every entry sharing a code
/// carried a byte-identical paragraph. Measured on a 1,144-line file: 110,509
/// bytes across 418 entries and two distinct strings, so 110,240 of it was one
/// of two paragraphs repeated. The array stays complete, which is what the
/// fail-loud rule is about; only the repetition goes.
///
/// A map rather than one entry in N: a reader wanting the advice for an entry
/// looks up its own "code", which it already has.
pub fn incomplete_guidance(incomplete: &[serde_json::Value]) -> serde_json::Value {
    let mut guidance = serde_json::Map::new();
    for entry in incomplete {
        let Some(code) = entry.get("code").and_then(|code| code.as_str()) else {
            continue;
        };
        if guidance.contains_key(code) {
            continue;
        }
        let text = gap_guidance(code);
        if !text.is_null() {
            guidance.insert(code.to_string(), text);
        }
    }
    serde_json::Value::Object(guidance)
}

/// Gaps carried by WP's own goals.
///
/// Returns the goals this pass judged, keyed by WP's obligation id, because
/// the proofread findings below can only be attributed to a goal that was
/// judged here.
/// The gap a goal WP proved can still leave, or None when it leaves none.
///
/// Reaching this at all means the property verdict disagreed with the goal,
/// since a property that consolidated to valid was skipped before the call.
/// Dead code is one way; resting on an unestablished hypothesis is the other,
/// and a goal in that second arm used to match neither test and go unreported
/// with the verdict reading proved over it.
fn proved_goal_gap(goal: &serde_json::Value, status: &str) -> Option<serde_json::Value> {
    let field = |name: &str| goal.get(name).cloned().unwrap_or_else(|| json!(null));
    if property_is_dead(goal) {
        return Some(json!({
            "code": incomplete_code::PROPERTY_DEAD,
            "reason": "WP proved this goal, but its property sits in code EVA proved unreachable.",
            "stable_goal_id": field("stable_goal_id"),
            "frama_c_goal_name": field("frama_c_goal_name"),
            "goal_kind": field("goal_kind"),
            "normalized_status": status,
            "property_status": field("normalized_property_status"),
        }));
    }

    // Before the hypotheses test, and separate from the dead test above it.
    // "valid_under_false_hypothesis" is a proof leaning on a hypothesis that
    // cannot hold, which is neither unreachable code nor a conditional proof:
    // property_is_dead matches only "_but_dead", and
    // goal_is_valid_under_hypotheses matches "valid_under_hyp", so a goal in
    // this state answered both tests false and produced no gap at all. check
    // then read "proved" over a proof that holds over no execution.
    // get_wp_goals already reported it, through
    // goal_needs_failure_classification, so the two paths disagreed.
    if status_is_vacuous(
        goal.get("normalized_property_status")
            .and_then(|value| value.as_str())
            .unwrap_or_else(|| property_normalized_status(goal)),
    ) {
        return Some(json!({
            "code": incomplete_code::PROPERTY_VACUOUS,
            "reason": "WP proved this goal, but Frama-C discharged its property only under a hypothesis that cannot hold, so the proof holds over no execution.",
            "stable_goal_id": field("stable_goal_id"),
            "frama_c_goal_name": field("frama_c_goal_name"),
            "goal_kind": field("goal_kind"),
            "normalized_status": status,
            "property_status": field("normalized_property_status"),

            // Why Frama-C called it vacuous, when the property row says.
            "vacuity_reason": field("vacuity_reason"),
            "vacuity_dependency": field("vacuity_dependency"),
        }));
    }
    if goal_is_valid_under_hypotheses(goal) {
        return Some(json!({
            "code": incomplete_code::VALID_UNDER_HYP,
            "reason": "WP proved this goal, but Frama-C consolidated its property as valid only under hypotheses that are not themselves established.",
            "stable_goal_id": field("stable_goal_id"),
            "frama_c_goal_name": field("frama_c_goal_name"),
            "goal_kind": field("goal_kind"),
            "normalized_status": status,
            "property_status": field("normalized_property_status"),

            // Which hypotheses, when the goal carries them.
            // enrich_goal_with_property_status resolves "deps" against the
            // property table, and naming them is the difference between this
            // finding and the guess the unproved-assumption finding has to
            // make.
            "hypotheses": field("hypotheses"),
        }));
    }
    None
}

/// Shorten the hypotheses of every VALID_UNDER_HYP entry for a summary: drop the
/// established ones (counted in hypotheses_established) and keep only the
/// property and its status. Entries stay one per goal, because summary and full
/// agree on incomplete[] and callers join on stable_goal_id. The receipt is built from the unshortened array first, and
/// detail "full" never calls this.
pub fn slim_valid_under_hyp(incomplete: &mut serde_json::Value) {
    for entry in incomplete.as_array_mut().into_iter().flatten() {
        if entry.get("code").and_then(|code| code.as_str()) != Some(incomplete_code::VALID_UNDER_HYP) {
            continue;
        }
        let Some(hypotheses) = entry.get_mut("hypotheses").and_then(|value| value.as_array_mut()) else {
            // No resolved list (null or absent): nothing was dropped, and the
            // count is still said so the field is on every summary entry.
            entry["hypotheses_established"] = serde_json::json!(0);
            continue;
        };
        let before = hypotheses.len();
        hypotheses.retain(|hypothesis| !check_goal_counts_as_progress(hypothesis));
        let established = before - hypotheses.len();
        for hypothesis in hypotheses.iter_mut().filter_map(|value| value.as_object_mut()) {
            hypothesis.retain(|key, _| key == "property" || key == "normalized_status");
        }
        // Without the count, an empty list cannot say whether the goal had no
        // hypotheses or all of them were established.
        entry["hypotheses_established"] = serde_json::json!(established);
    }
}

pub fn wp_goal_gaps<'a>(
    incomplete: &mut Vec<serde_json::Value>,
    eva_alarms: &'a serde_json::Value,
    wp_goals: &'a serde_json::Value,
) -> BTreeMap<&'a str, &'a serde_json::Value> {
    // Lemma goals are reported once, as LEMMA_NOT_PROVED, which says the thing
    // that matters: WP assumed it everywhere. A second GOAL_NOT_VALID for the
    // same obligation is noise.
    let lemma_markers: HashSet<&str> = eva_alarms
        .as_array()
        .map(|alarms| {
            alarms
                .iter()
                .filter(|alarm| alarm.get("kind").and_then(|value| value.as_str()) == Some("lemma"))
                .filter_map(value_marker)
                .collect()
        })
        .unwrap_or_default();

    // Which goals the loop below actually judged, keyed by WP's own obligation
    // id and carrying the identity the loop reported them under.
    //
    // Keyed on "wpo" rather than "stable_goal_id" because the two arrays reach
    // here by different routes. wp_goals is enriched against the property table
    // and so carries source_location and predicate, both of which
    // stable_goal_id_for digests; the proofread report is built from the raw
    // fetchGoals array, which has neither, so the same goal digests to two
    // different ids. Matching on those ids matched nothing at all. "wpo" is
    // assigned by WP itself and is present before any enrichment.
    let mut judged_goals: BTreeMap<&str, &serde_json::Value> = BTreeMap::new();

    if let Some(goals) = wp_goals.as_array() {
        for goal in goals {
            if check_goal_counts_as_progress(goal) {
                continue;
            }
            if goal
                .get("property")
                .or_else(|| goal.get("property_marker"))
                .and_then(|value| value.as_str())
                .is_some_and(|marker| lemma_markers.contains(marker))
            {
                continue;
            }

            // Recorded past every skip above, so the set cannot disagree with
            // what this loop judged. Built beside the loop instead, it already
            // diverged: the lemma skip is here and was not there.
            if let Some(wpo) = goal
                .get("wpo_id")
                .or_else(|| goal.get("wpo"))
                .and_then(|value| value.as_str())
            {
                judged_goals.insert(wpo, goal);
            }

            // own_status, not the consolidated one: the property verdict is
            // what the skip above already judged, and letting it answer here is
            // the bug this branch's comment records.
            let status = own_status(goal).unwrap_or("unknown");

            // A goal WP proved is not a failing goal, whatever the consolidated
            // property says, so GOAL_NOT_VALID would be the wrong sentence for
            // anything in here. check_goal_counts_as_progress reads
            // counts_as_progress, which enrich_goal_with_property_status
            // overwrites with the property verdict, so a valid goal attached to
            // a dead property arrived here as GOAL_NOT_VALID. On
            // abs-int-buggy.c that produced all three findings while the real
            // overflow was reported nowhere.
            //
            // Reaching this branch at all means the property verdict disagreed
            // with the goal, since a property that consolidated to valid would
            // have been skipped above. Dead code is one way; resting on an
            // unestablished hypothesis is the other, and a goal in that second
            // arm used to match neither test and go unreported, with the
            // verdict reading proved over it.
            if is_proved(status) {
                incomplete.extend(proved_goal_gap(goal, status));
                continue;
            }
            incomplete.push(json!({
                "code": incomplete_code::GOAL_NOT_VALID,
                "reason": "WP has a non-valid goal.",
                "stable_goal_id": goal.get("stable_goal_id").cloned().unwrap_or_else(|| json!(null)),
                "frama_c_goal_name": goal.get("frama_c_goal_name").cloned().unwrap_or_else(|| json!(null)),
                "goal_kind": goal.get("goal_kind").cloned().unwrap_or_else(|| json!(null)),
                "normalized_status": status,
            }));
            if status.eq_ignore_ascii_case("timeout") {
                incomplete.push(json!({
                    "code": incomplete_code::PROVER_TIMEOUT,
                    "reason": "A WP prover timed out on this goal.",
                    "stable_goal_id": goal.get("stable_goal_id").cloned().unwrap_or_else(|| json!(null)),
                    "frama_c_goal_name": goal.get("frama_c_goal_name").cloned().unwrap_or_else(|| json!(null)),
                    "goal_kind": goal.get("goal_kind").cloned().unwrap_or_else(|| json!(null)),
                    "normalized_status": status,
                }));
            }
        }
    }
    judged_goals
}

/// Gaps that only the proofread pass sees: an assumption WP took on faith, a
/// contract that constrains nothing it writes, a callee contract believed
/// rather than proved.
fn proofread_finding_gaps(
    incomplete: &mut Vec<serde_json::Value>,
    wp: &serde_json::Value,
    judged_goals: &BTreeMap<&str, &serde_json::Value>,
) {
    if let Some(findings) = wp
        .get("proofread_report")
        .and_then(|report| report.get("findings"))
        .and_then(|findings| findings.as_array())
    {
        for finding in findings {
            let category = finding.get("category").and_then(|value| value.as_str());
            if category == Some("unproved_assumption") {
                // A goal the loop above did not judge is out of scope, or had
                // its property consolidated to valid by something else. Either
                // way GOAL_NOT_VALID already speaks for everything in scope, so
                // dropping it costs no gap report and keeps the verdict honest.
                let Some(judged) = finding
                    .get("wpo")
                    .and_then(|value| value.as_str())
                    .and_then(|wpo| judged_goals.get(wpo))
                else {
                    continue;
                };
                incomplete.push(json!({
                    "code": incomplete_code::UNPROVED_ASSUMPTION,
                    "reason": finding.get("why_problem").cloned().unwrap_or_else(|| json!(
                        "WP assumes an unproved assertion or postcondition, so a goal reported valid may rest on it."
                    )),
                    "function": finding.get("function").cloned().unwrap_or_else(|| json!(null)),

                    // Taken from the goal the loop judged, not from the
                    // finding. The same goal is also reported as
                    // GOAL_NOT_VALID, and the name alone does not say which
                    // one, since Frama-C names every unnamed assertion in a
                    // function "Assertion". Pairing the two is the whole point
                    // of carrying an id, and the finding's own id is digested
                    // from the raw goal, so it never equals the one
                    // GOAL_NOT_VALID reports.
                    "stable_goal_id": judged.get("stable_goal_id").cloned().unwrap_or_else(|| json!(null)),
                    "frama_c_goal_name": finding.get("trigger").cloned().unwrap_or_else(|| json!(null)),
                    "goal_kind": finding.get("clause_or_goal_kind").cloned().unwrap_or_else(|| json!(null)),
                }));
                continue;
            }
            if category == Some("result_unconstrained") {
                // Completeness, like unconstrained_assigns: every goal can be
                // valid while this is reported, because what it names is a
                // contract that permits outcomes it never explains.
                incomplete.push(json!({
                    "code": incomplete_code::RESULT_UNCONSTRAINED,
                    "reason": finding.get("message").cloned().unwrap_or_else(|| json!(
                        "The contract bounds the result without determining it."
                    )),
                    "function": finding.get("function").cloned().unwrap_or_else(|| json!(null)),
                    "result_range": finding.get("result_range").cloned().unwrap_or_else(|| json!(null)),
                    "undetermined_results": finding.get("undetermined_results").cloned().unwrap_or_else(|| json!(null)),
                }));
                continue;
            }
            if category == Some("unconstrained_assigns") {
                // Every goal can be valid while this is reported: it says the
                // contract left a written location free, so the proof covers
                // less than its goal count reads as. Landing here makes the
                // verdict "incomplete", which is the point, since a run whose
                // goals are all valid is exactly the run that would otherwise
                // read "proved" over a contract that establishes nothing about
                // what it wrote.
                incomplete.push(json!({
                    "code": incomplete_code::UNCONSTRAINED_ASSIGNS,
                    "reason": finding.get("message").cloned().unwrap_or_else(|| json!(
                        "The contract assigns a location no postcondition constrains."
                    )),
                    "function": finding.get("function").cloned().unwrap_or_else(|| json!(null)),
                    "assigns_target": finding.get("assigns_target").cloned().unwrap_or_else(|| json!(null)),
                }));
                continue;
            }
            if category == Some("unresolved_call") {
                // Not gated on any goal. WP's answer to a call it cannot name
                // is to assume the worst callee set, which leaves goals that
                // look like prover timeouts, so the run this has to fire on is
                // exactly the one whose goals all carry another code already.
                incomplete.push(json!({
                    "code": incomplete_code::INDIRECT_CALL_UNRESOLVED,
                    "reason": finding.get("message").cloned().unwrap_or_else(|| json!(
                        "A call names no callee, so WP assumed it could reach any function."
                    )),
                    "function": finding.get("function").cloned().unwrap_or_else(|| json!(null)),
                    "callee_expression": finding.get("callee_expression").cloned().unwrap_or_else(|| json!(null)),
                    "stmt_id": finding.get("stmt_id").cloned().unwrap_or_else(|| json!(null)),
                    "source_location": finding.get("source_location").cloned().unwrap_or_else(|| json!(null)),

                    // Says plainly that this reads the call shape and not the
                    // annotation, so a reader who has already written the
                    // clause is not left thinking it did not take.
                    "reports": "the call shape, not whether a calls clause is present",
                }));
                continue;
            }
            if category != Some("assumed_callee_contract") {
                continue;
            }
            incomplete.push(json!({
                "code": incomplete_code::ASSUMED_CALLEE_CONTRACT,
                "reason": finding.get("message").cloned().unwrap_or_else(|| json!("WP relied on a direct callee contract with no finite assigns clause.")),
                "function": finding.get("function").cloned().unwrap_or_else(|| json!(null)),
                "callee": finding.get("callee").cloned().unwrap_or_else(|| json!(null)),
                "source_location": finding.get("source_location").cloned().unwrap_or_else(|| json!(null)),
            }));
        }
    }
}

/// What a variant varied that could change the analysed code. `model` is not
/// in it: no WP option reaches the AST.
type AstInputs = (Vec<String>, Option<String>);

/// Per AST digest, the variants that produced it, one entry per distinct set of
/// AST-relevant inputs. A second entry under one digest is the finding: two
/// configurations asked for different code and got the same. Repeats within a
/// group are a model sweep and are not.
pub(crate) type DigestGroups = std::collections::HashMap<String, Vec<(String, AstInputs)>>;

/// The machdep file's content digest, or None for a name that opens no file.
///
/// The printed AST omits the machine model: char-signedness.c prints the same
/// under gcc_x86_64 and a riscv64 YAML and proves on only one. Content rather
/// than path, so one YAML under two paths is still one machine.
pub fn machdep_digest(machdep: Option<&str>) -> Option<String> {
    let file = std::fs::File::open(machdep?).ok()?;
    crate::state::sha256_hex_of_reader(file)
        .ok()
        .map(|(digest, _)| digest)
}

/// What two variants must share to have analysed the same program: the printed
/// AST and the machine it was typed under.
pub(crate) fn variant_program_key(entry: &serde_json::Value) -> Option<String> {
    let digest = entry.get("ast_digest")?.as_str()?;
    let machine = entry
        .get("machdep_digest")
        .and_then(|value| value.as_str())
        .or_else(|| entry.get("machdep").and_then(|value| value.as_str()))
        .unwrap_or("");
    Some(format!("{digest}\0{machine}"))
}

/// The verdict over a finished set of variant entries.
///
/// Free-standing so the decision can be tested without a Frama-C instance: the
/// case that matters most is the one no integration test can stage, a run where
/// every variant proved and no digest was ever established.
/// Take "label", or the first "label#n" nobody has taken, and record it.
///
/// Looped, not suffixed once: a caller who passes "a" twice and also passes
/// "a#1" would otherwise get two variants called "a#1", and duplicate_ast
/// names a label, so it would point at whichever of them landed first.
pub(crate) fn claim_label(
    taken: &mut std::collections::HashSet<String>,
    label: String,
    from: usize,
) -> String {
    if taken.insert(label.clone()) {
        return label;
    }
    (from..)
        .map(|suffix| format!("{label}#{suffix}"))
        .find(|candidate| taken.insert(candidate.clone()))
        .unwrap_or(label)
}

pub fn check_variants_summary(results: Vec<serde_json::Value>) -> serde_json::Value {
    let digest_of = |entry: &serde_json::Value| {
        entry
            .get("ast_digest")
            .and_then(|value| value.as_str())
            .map(str::to_string)
    };

    let duplicate_count = results
        .iter()
        .filter(|entry| entry.get("duplicate_ast").is_some())
        .count();
    let all_proved = results
        .iter()
        .all(|entry| entry.get("verdict").and_then(|v| v.as_str()) == Some("proved"));
    let distinct_asts = results
        .iter()
        .filter_map(variant_program_key)
        .collect::<std::collections::HashSet<_>>()
        .len();

    // A digest that could not be established compares equal to nothing, so a
    // variant carrying one was never compared to anything. Counted and
    // reported, because the alternative is the failure this tool exists to
    // catch, one level up: with no digests at all the summary would read
    // distinct_asts 0, duplicate_ast_count 0, verdict proved, which is
    // indistinguishable from a matrix that really was checked and really was
    // clean. A comparison that did not happen must not read as one that
    // happened and found nothing.
    let unestablished = results
        .iter()
        .filter(|entry| digest_of(entry).is_none())
        .count();

    let reason = if duplicate_count > 0 {
        json!(
            "Two or more variants asked for different code and analysed byte-identical \
               ASTs, so they are one configuration checked twice rather than several \
               checked once. Equal goal counts cannot show this; the digests can. \
               Variants that differ only in the WP model are not counted here: no proof \
               option changes the AST, so sharing one is expected."
        )
    } else if unestablished > 0 {
        json!(
            "At least one variant has no AST digest, so it was compared to nothing and this \
               run cannot say whether the configurations differ. Read \
               proof_receipt.subject.ast_digest_unavailable_reason on that variant: the usual \
               causes are the ast-utils plug-in not being installed and printSource outrunning \
               its budget on a large project."
        )
    } else {
        serde_json::Value::Null
    };

    json!({
        "schema": "frama-c-mcp.check-variants.v2",

        // Not "proved" unless every variant proved AND every pair was actually
        // comparable. Both gaps mean the same thing: the question this tool was
        // asked has not been answered.
        "verdict": if duplicate_count == 0 && unestablished == 0 && all_proved {
            "proved"
        } else {
            "incomplete"
        },
        "variant_count": results.len(),
        "distinct_asts": distinct_asts,
        "duplicate_ast_count": duplicate_count,
        "ast_digest_unavailable_count": unestablished,
        "reason": reason,
        "variants": results,
    })
}

pub fn check_incomplete_items(
    rte: Option<bool>,
    reload: &serde_json::Value,
    eva: &serde_json::Value,
    eva_alarms: &serde_json::Value,
    wp: &serde_json::Value,
    wp_goals: &serde_json::Value,
    wanted: WantedAnalyses,
) -> Vec<serde_json::Value> {
    let mut incomplete = Vec::new();
    ast_diagnostic_gaps(&mut incomplete, reload, AST_WARNING_ALLOWLIST);
    incomplete.extend(compile_flags_dropped_gap(reload));
    unrequested_analysis_gaps(&mut incomplete, rte, wp, wanted);
    step_failure_gaps(
        &mut incomplete,
        reload,
        eva,
        eva_alarms,
        wp,
        wp_goals,
        wanted,
    );
    property_row_gaps(
        &mut incomplete,
        eva_alarms.as_array().into_iter().flatten(),
        wp_goals,
        !super::wpcli::is_isolated_wp_run(wp),
    );
    let judged_goals = wp_goal_gaps(&mut incomplete, eva_alarms, wp_goals);
    proofread_finding_gaps(&mut incomplete, wp, &judged_goals);
    incomplete
}

/// Warning categories this server has read and declared benign, with the
/// reason it is willing to say so. Empty on purpose: silence about a category
/// nobody has looked at would be this server deciding a warning is harmless
/// without saying so. A row leaves the aggregate below and goes nowhere else.
pub const AST_WARNING_ALLOWLIST: &[(&str, &str)] = &[];

/// The code and reason a category becomes, for the two the front end drops
/// soundness with. The spellings come from the module that reads them off the
/// log, so the classifier and the zero rows cannot disagree about what a
/// category is called.
fn ast_soundness_reason(category: &str) -> Option<(&'static str, &'static str)> {
    match category {
        project::ASM_CLOBBER => Some((
            incomplete_code::AST_ASM_CLOBBER,
            "Frama-C assumed inline assembly has no effects beyond its operands, so the analyzed statement is weaker than the compiled one.",
        )),
        project::ATTRS_UNKNOWN => Some((
            incomplete_code::AST_UNKNOWN_ATTRIBUTE,
            "Frama-C ignored an unknown attribute, so the analyzed declaration differs from the source.",
        )),
        _ => None,
    }
}

/// What the parse of the loaded files cost, read off the reload payload.
///
/// The two soundness classes get a code each; everything else that nobody has
/// classified or allowlisted shares one aggregate entry, because a payload
/// carrying one entry per category is unbounded in the size of the program.
///
/// The allowlist is a parameter rather than a read of the const below, so a
/// test can prove that a row removes its category from the aggregate and
/// changes nothing else. A guard over an empty const proves neither.
pub fn ast_diagnostic_gaps(
    incomplete: &mut Vec<serde_json::Value>,
    reload: &serde_json::Value,
    allowlist: &[(&str, &str)],
) {
    let diagnostics = &reload["ast_reload_health"]["parse_diagnostics"];

    // No completeness flag on any of this, and that is a property of how the
    // record is produced rather than an omission. It is always a process's boot
    // parse, because ensure_main_spawned respawns rather than hand back a
    // reparse, and a boot parse can neither miss a warn-once category nor pick
    // up a concurrent call's output. So a zero here is evidence of absence,
    // which is what lets the zero-count branch below skip a category instead of
    // having to hedge it, and it is what keeps two checks of one session
    // reporting the same codes: an entry that appeared only on the second would
    // move proof_receipt.sha256, since the receipt digests incomplete. A record
    // that says why it is empty is a finding rather than silence. Reading it as
    // a clean parse would let check answer "proved" on the one shape where
    // nothing established that the analyzed program is the compiled one, which
    // is the claim these codes exist to make.
    if let Some(reason) = diagnostics["unavailable"].as_str() {
        incomplete.push(json!({
            "code": incomplete_code::AST_PARSE_DIAGNOSTICS_UNAVAILABLE,
            "reason": "This server has no record of what Frama-C's front end dropped while parsing, so nothing here says the analyzed program is the compiled one.",
            "detail": reason,
        }));
        return;
    }

    let Some(categories) = diagnostics["categories"].as_object() else {
        return;
    };

    let mut unclassified = serde_json::Map::new();
    for (category, record) in categories {
        if record["count"].as_u64().unwrap_or(0) == 0 {
            continue;
        }
        if let Some((code, reason)) = ast_soundness_reason(category) {
            incomplete.push(json!({
                "code": code,
                "reason": reason,
                "category": category,
                "count": record["count"],
                "count_unit": record["count_unit"],
                "locations": record["locations"],
                "locations_omitted": record["locations_omitted"],
            }));
            continue;
        }

        // A classified category left the loop above, so the only thing that
        // keeps one out of the aggregate here is a row saying why its silence
        // is deliberate.
        if !allowlist.iter().any(|(allowed, _)| allowed == category) {
            // The whole record, not the bare count. One entry is what keeps the
            // payload bounded in the number of categories; dropping the unit
            // and the capped sample inside it would leave a caller a number it
            // cannot interpret and a warning it cannot find, and buys nothing,
            // since each sample is already capped.
            unclassified.insert(category.clone(), record.clone());
        }
    }

    if !unclassified.is_empty() {
        incomplete.push(json!({
            "code": incomplete_code::AST_UNCLASSIFIED_WARNING,
            "reason": "Frama-C emitted parse warnings in categories this server has not classified, so their effect on the analyzed program is unknown.",
            "categories": unclassified,
        }));
    }
}
