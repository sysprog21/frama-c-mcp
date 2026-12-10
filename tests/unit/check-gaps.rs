use std::time::Duration;
use serde_json::json;
use crate::server_fixture::{lazy_server, MISSING_FRAMA_C};
use frama_c_mcp::error::FramaCError;

use frama_c_mcp::mcp::server::*;
use frama_c_mcp::mcp::server::analysis::wp_backend_anomaly_left_goal_unjudged;
use frama_c_mcp::mcp::server::verdicts::{goal_needs_failure_classification, property_is_dead, render_sequent};

// The band this file was named after now has a module of its own in src/, for
// the same reason this file came out of tests/unit/server.rs.
use frama_c_mcp::mcp::server::wpcli::parse_smoke_output;
use frama_c_mcp::mcp::server::checkgaps::{
    allocation_clause_gaps,
    check_blocked_reason,
    check_incomplete_items,
    check_variants_summary,
    machdep_digest,
    gap_guidance,
    incomplete_guidance,
    memory_model_hypothesis_gap,
    smoke_test_gaps,
    weakening_model_selectors,
    wp_message_gaps,
    memory_model_unchecked_gap,
    probe_absent,
    check_next_call, incomplete_code, wp_goal_gaps, NextCallInputs,
    WantedAnalyses,
};
use frama_c_mcp::mcp::server::selfcheck::{
    buggy_fixture_reason, fixed_fixture_reason,
};

/// Guidance is carried once per code, not once per entry.
///
/// The text is a pure function of the code, so an array with 417 PROPERTY_DEAD
/// entries repeated one paragraph 417 times: measured at 110,509 bytes across
/// 418 entries and two distinct strings on a 1,144-line file. The entries stay,
/// because a verification gap must be loud and the array being complete is what
/// makes "verdict" mean anything; only the repetition goes.
#[test]
fn guidance_is_carried_once_per_code() {
    let entries = vec![
        json!({"code": "PROPERTY_DEAD", "descr": "a"}),
        json!({"code": "PROPERTY_DEAD", "descr": "b"}),
        json!({"code": "GOAL_NOT_VALID", "descr": "c"}),
        json!({"code": "NOT_A_REAL_CODE", "descr": "d"}),
        json!({"descr": "no code at all"}),
    ];
    let guidance = incomplete_guidance(&entries);
    let map = guidance.as_object().expect("guidance object");

    // One key per distinct code that has advice, and nothing for a code that
    // has none. A consumer looks up its own entry's code and may miss.
    assert!(map.contains_key("PROPERTY_DEAD"));
    assert!(!map.contains_key("NOT_A_REAL_CODE"), "{map:?}");
    assert_eq!(map.get("PROPERTY_DEAD"), Some(&gap_guidance("PROPERTY_DEAD")));

    // Repetition is what this removes, so a second entry of a known code adds
    // nothing, and the map never grows past the number of distinct codes.
    assert!(map.len() <= 2, "{map:?}");

    // An entry with no code is skipped rather than panicking or keying on null.
    assert!(!map.contains_key(""));
}

/// `check` used to report verdict "proved" on a program whose own alarm payload
/// carried an undischarged RTE assertion.
///
/// The array shape here is what the alarms want really returns: the whole
/// kernel property table, contract clauses included. An earlier version of this
/// test used a hand-shaped one-element array and passed while the live payload
/// made every contracted program report incomplete.
#[test]
fn undischarged_rte_alarm_makes_check_incomplete() {
    let properties = json!([
        {"kind": "requires", "descr": "requires x >= 0", "status": "unknown", "property": "#p1"},
        {"kind": "ensures", "descr": "ensures \\result == x", "status": "unknown", "property": "#p2"},
        {"kind": "behavior", "descr": "default behavior", "status": "unknown", "property": "#p3"},
        {"kind": "assert", "descr": "assert rte: mem_access: \\valid_read(p);", "status": "unknown", "property": "#p4"},
        // EVA tags its own alarms with a different emitter prefix. Matching
        // only "rte" missed these, the false-negative direction that lets check
        // report a proof it does not have.
        {"kind": "assert", "descr": "assert Eva: signed_overflow: a + 1 <= 2147483647;", "status": "unknown", "property": "#p5"},
        // A caller-written assert carries no emitter prefix and is judged by
        // the WP goal loop, not here.
        {"kind": "assert", "descr": "assert x > 0;", "status": "unknown", "property": "#p6"},
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &properties,
        &json!({"ok": true}),
        &json!([]),
        WantedAnalyses::BOTH,
    );
    let alarms: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| i["code"] == "ALARM_NOT_VALID")
        .collect();
    assert_eq!(
        alarms.len(),
        2,
        "only the RTE assertion is an alarm; contract clauses are judged by the \
         WP goal loop and are still unknown in this pre-WP snapshot: {items:?}"
    );
    let flagged: Vec<&serde_json::Value> = alarms.iter().map(|a| &a["property"]).collect();
    assert_eq!(flagged, vec![&json!("#p4"), &json!("#p5")]);
}

fn reload_with_categories(categories: serde_json::Value) -> serde_json::Value {
    json!({"ast_reload_health": {"parse_diagnostics": {"categories": categories}}})
}

fn ast_gaps(reload: &serde_json::Value) -> Vec<serde_json::Value> {
    check_incomplete_items(
        Some(true),
        reload,
        &json!({"ok": true}),
        &json!([]),
        &json!({"ok": true}),
        &json!([]),
        WantedAnalyses::BOTH,
    )
    .into_iter()
    .filter(|item| {
        item["code"]
            .as_str()
            .is_some_and(|code| code.starts_with("AST_"))
    })
    .collect()
}

fn record(count: u64, unit: &str) -> serde_json::Value {
    json!({"count": count, "count_unit": unit, "locations": [], "locations_omitted": 0})
}

/// Each soundness class is its own code, and everything nobody classified
/// shares one entry: a payload with an entry per category grows with the
/// program rather than with the finding.
#[test]
fn ast_parse_losses_make_check_incomplete() {
    let reload = reload_with_categories(
        json!({
            "kernel:asm:clobber": record(2, "sites"),
            "kernel:attrs:unknown": record(1, "distinct_attribute_names"),
            "kernel:typing:implicit-function-declaration": record(1, "sites"),
            "kernel:annot:unknown": record(3, "sites"),
        }),
    );
    let items = ast_gaps(&reload);
    let codes: Vec<_> = items.iter().filter_map(|item| item["code"].as_str()).collect();
    assert_eq!(
        codes,
        vec![
            "AST_ASM_CLOBBER",
            "AST_UNKNOWN_ATTRIBUTE",
            "AST_UNCLASSIFIED_WARNING"
        ],
        "{items:?}"
    );

    let aggregate = items.last().unwrap();

    // Each category keeps its whole record, so the one entry is still enough to
    // read the number and reach the site.
    assert_eq!(
        aggregate["categories"],
        json!({
            "kernel:annot:unknown": record(3, "sites"),
            "kernel:typing:implicit-function-declaration": record(1, "sites"),
        })
    );
    assert_eq!(items[0]["count"], 2);
    assert_eq!(items[1]["count_unit"], "distinct_attribute_names");
}

/// A category with a zero count is not a finding, so a clean parse carries no
/// AST code at all.
#[test]
fn a_clean_parse_carries_no_ast_code() {
    let reload = reload_with_categories(
        json!({
            "kernel:asm:clobber": record(0, "sites"),
            "kernel:attrs:unknown": record(0, "distinct_attribute_names"),
        }),
    );
    assert!(ast_gaps(&reload).is_empty());
}

/// No entry carries a completeness flag, because there is nothing for one to
/// say: the record is always a boot parse, ensure_main_spawned having
/// respawned rather than hand back a reparse.
///
/// The property that buys is that two checks of one session report the same
/// codes. An entry that appeared only on the second would move
/// proof_receipt.sha256, since the receipt digests incomplete, and two runs of
/// the same thing would stop matching.
#[test]
fn ast_codes_do_not_depend_on_when_the_caller_asked() {
    let categories = json!({
        "kernel:asm:clobber": record(2, "sites"),
        "kernel:typing:implicit-function-declaration": record(1, "sites"),
    });
    let items = ast_gaps(&reload_with_categories(categories));
    assert_eq!(items.len(), 2, "{items:?}");
    for item in &items {
        assert!(item["counts_are_complete"].is_null(), "{item:?}");
    }

    // A zero is evidence of absence rather than a category that may have been
    // suppressed, which is what lets it be silent.
    let quiet = ast_gaps(&reload_with_categories(json!({
        "kernel:attrs:unknown": record(0, "distinct_attribute_names"),
    })));
    assert!(quiet.is_empty(), "{quiet:?}");
}

/// The categories 22.1.2 named are not candidates for the aggregate; every
/// other warning category, including compilation-database ambiguity, is.
#[test]
fn compilation_database_warnings_reach_the_unclassified_aggregate() {
    let reload = reload_with_categories(
        json!({
            "kernel:asm:clobber": record(2, "sites"),
            "kernel:attrs:unknown": record(2, "distinct_attribute_names"),
            "kernel:pp:compilation-db": record(1, "sites"),
        }),
    );
    let items = ast_gaps(&reload);
    assert_eq!(
        items.last().unwrap()["categories"],
        json!({"kernel:pp:compilation-db": record(1, "sites")})
    );
}

/// A missing or malformed parse record is silence, not a finding. An older
/// reload payload has no parse_diagnostics key at all.
#[test]
fn a_reload_without_parse_diagnostics_carries_no_ast_code() {
    assert!(ast_gaps(&json!({"ast_reload_health": {"checked": true}})).is_empty());
}

/// An abort is a gap only when it cost a goal its verdict.
///
/// The anomaly text below is verbatim from Frama-C 33 on
/// tests/fixtures/pointer-cast-anomaly.c under Typed+nocast. Read it before
/// changing this: WP names a goal *kind* there, "Goal Property:", drawn from a
/// fixed table. It names no goal, so there is nothing in the message to match a
/// goal against, and an earlier gate that tried scored false on every real run.
/// The link from the abort to the obligation it cost is the goal's own FAILED
/// status, which is what this reads.
#[test]
fn backend_anomaly_counts_only_when_a_goal_went_unjudged() {
    let diagnosis = json!({
        "kind": "why3_anomaly_with_pointer_cast",
        "anomalies": ["Goal Property:\n  running prover Alt-Ergo:2.6.3 failed \
                       ([Why3 Error] anomaly: Invalid_argument(\"unbound variable in of_term\"))"],
    });

    // WP runs several provers and keeps the first that answers, so one driver
    // crashing on a goal another proved costs nothing. Reporting that as
    // incomplete turns a fully proved run into a gap over a hiccup.
    let all_decided = json!([
        {"name": "Post-condition", "normalized_status": "valid"},
        {"name": "Assertion", "normalized_status": "timeout"}
    ]);
    assert!(!wp_backend_anomaly_left_goal_unjudged(&diagnosis, &all_decided));

    // A FAILED goal is one no prover answered.
    let unjudged = json!([
        {"name": "Post-condition", "wpo": "typed_nocast_nextblk_ensures", "normalized_status": "failed"},
        {"name": "Assertion", "normalized_status": "valid"}
    ]);
    assert!(wp_backend_anomaly_left_goal_unjudged(&diagnosis, &unjudged));

    // No anomaly on the stream, so no abort to attribute anything to, however
    // the goals came out.
    assert!(!wp_backend_anomaly_left_goal_unjudged(
        &serde_json::Value::Null,
        &unjudged
    ));
}

/// A goal WP proved whose property Frama-C would not call valid. Both shapes
/// fell through every branch of the goal loop: `counts_as_progress` is false so
/// the skip at the top does not fire, and the goal's own status is `valid` so
/// `GOAL_NOT_VALID` does not either. `verdict` then read `proved` over a proof
/// resting on something nothing established.
#[test]
fn a_goal_proved_only_under_hypotheses_is_a_gap() {
    // Shape one: the consolidated property status says it outright.
    let consolidated = json!([{
        "stable_goal_id": "g1",
        "frama_c_goal_name": "Post-condition",
        "goal_kind": "spec",
        "normalized_status": "valid",
        "normalized_property_status": "valid_under_hyp",
        "counts_as_progress": false
    }]);

    // Shape two: the property consolidated to plain valid, but the goal's deps
    // name one that did not. enrich_goal_with_property_status resolves those
    // into "hypotheses" and already writes counts_as_progress false from it.
    let via_deps = json!([{
        "stable_goal_id": "g2",
        "frama_c_goal_name": "Assertion 'leans'",
        "goal_kind": "user_assert",
        "normalized_status": "valid",
        "normalized_property_status": "valid",
        "counts_as_progress": false,
        "hypotheses": [
            {"property": "#p9", "normalized_status": "unknown", "counts_as_progress": false}
        ]
    }]);
    for goals in [consolidated, via_deps] {
        let items = check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &json!([]),
            &json!({"ok": true}),
            &goals,
            WantedAnalyses::BOTH,
        );
        let flagged: Vec<&serde_json::Value> = items
            .iter()
            .filter(|item| item["code"] == "VALID_UNDER_HYP")
            .collect();
        assert_eq!(flagged.len(), 1, "{items:?}");

        // Not a failing goal, so the sentence GOAL_NOT_VALID writes would be
        // the wrong one.
        assert!(
            !items.iter().any(|item| item["code"] == "GOAL_NOT_VALID"),
            "{items:?}"
        );
    }
}

/// The three neighbours this must not swallow. Dead code is a different
/// finding, a disproved goal is a failing goal, and a goal that stands on its
/// own is no gap at all.
#[test]
fn valid_under_hyp_stays_out_of_its_neighbours_cases() {
    let goals = json!([
        // Unreachable code, which PROPERTY_DEAD already reports.
        {
            "stable_goal_id": "dead",
            "normalized_status": "valid",
            "normalized_property_status": "valid_but_dead",
            "counts_as_progress": false
        },
        // Disproved under hypotheses, with the goal's own status valid so this
        // reaches the predicate rather than stopping at the branch above it.
        // requires_hypotheses is true for this status too, and it ends in the
        // same suffix, which is why neither that flag nor a suffix match would
        // have done.
        {
            "stable_goal_id": "disproved",
            "normalized_status": "valid",
            "normalized_property_status": "invalid_under_hyp",
            "counts_as_progress": false
        },
        // A plainly failing goal, so the GOAL_NOT_VALID assertion below is
        // carried by a goal that earns it.
        {
            "stable_goal_id": "failing",
            "normalized_status": "timeout",
            "normalized_property_status": "unknown",
            "counts_as_progress": false
        },
        // Proved, and every hypothesis under it is proved too.
        {
            "stable_goal_id": "clean",
            "normalized_status": "valid",
            "normalized_property_status": "valid",
            "counts_as_progress": true,
            "hypotheses": [
                {"property": "#p1", "normalized_status": "valid", "counts_as_progress": true}
            ]
        }
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &json!([]),
        &json!({"ok": true}),
        &goals,
        WantedAnalyses::BOTH,
    );
    assert!(
        !items.iter().any(|item| item["code"] == "VALID_UNDER_HYP"),
        "{items:?}"
    );
    assert!(items.iter().any(|item| item["code"] == "PROPERTY_DEAD"));
    assert!(items.iter().any(|item| item["code"] == "GOAL_NOT_VALID"));
}

/// The hypotheses are the point. Naming them is what this finding has and the
/// unproved-assumption finding cannot get, since WP goal metadata carries no
/// statement ordering to derive it from.
#[test]
fn valid_under_hyp_carries_the_hypotheses_it_rests_on() {
    let goals = json!([{
        "stable_goal_id": "g1",
        "frama_c_goal_name": "Post-condition",
        "normalized_status": "valid",
        "normalized_property_status": "valid_under_hyp",
        "counts_as_progress": false,
        "hypotheses": [
            {"property": "#p9", "normalized_status": "unknown", "counts_as_progress": false}
        ]
    }]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &json!([]),
        &json!({"ok": true}),
        &goals,
        WantedAnalyses::BOTH,
    );
    let flagged = items
        .iter()
        .find(|item| item["code"] == "VALID_UNDER_HYP")
        .expect("the goal is reported");
    assert_eq!(flagged["hypotheses"][0]["property"], "#p9");
    assert_eq!(flagged["stable_goal_id"], "g1");
    assert_eq!(flagged["property_status"], "valid_under_hyp");
}

/// The proofread report is built from the raw goal array, which is unfiltered
/// by function and cumulative across `startProofs` calls, while `wp_goals` is
/// scoped and carries the consolidated property verdict. `verdict` reads
/// `proved` only when `incomplete` is empty, so an entry mined from the report
/// without checking the scoped set could flip a verdict on a goal the goal loop
/// had deliberately passed over.
#[test]
fn unproved_assumption_reaches_the_verdict_only_for_a_judged_goal() {
    let wp = json!({
        "ok": true,
        "proofread_report": {
            "findings": [
                // The stable ids here deliberately differ from the ones on
                // wp_goals below. That is what production looks like: the
                // report is digested from raw goals, wp_goals from enriched
                // ones, and stable_goal_id_for digests source_location and
                // predicate, which only enrichment supplies. Joining on
                // stable_goal_id matched nothing at all and silently dropped
                // every entry. The join is on wpo, which WP assigns itself.
                {
                    "category": "unproved_assumption",
                    "wpo": "typed_f_assert",
                    "stable_goal_id": "raw-digest-in-scope",
                    "function": "target",
                    "trigger": "Assertion 'open'",
                    "clause_or_goal_kind": "user_assert",
                    "why_problem": "WP assumes an unproved assertion."
                },
                {
                    "category": "unproved_assumption",
                    "wpo": "typed_other_ensures",
                    "stable_goal_id": "raw-digest-out-of-scope",
                    "function": "other",
                    "trigger": "Post-condition",
                    "clause_or_goal_kind": "spec",
                    "why_problem": "WP assumes an unproved postcondition."
                },
                {
                    "category": "unproved_assumption",
                    "wpo": "typed_f_assert_2",
                    "stable_goal_id": "raw-digest-consolidated-valid",
                    "function": "target",
                    "trigger": "Assertion 'discharged'",
                    "clause_or_goal_kind": "user_assert",
                    "why_problem": "WP assumes an unproved assertion."
                }
            ]
        }
    });
    let wp_goals = json!([
        {"wpo": "typed_f_assert", "stable_goal_id": "enriched-in-scope", "normalized_status": "unknown"},
        // In scope, but something else discharged the property, so the goal
        // loop passes over it and so must this.
        {"wpo": "typed_f_assert_2", "stable_goal_id": "enriched-consolidated-valid", "normalized_status": "unknown", "counts_as_progress": true}
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &json!([]),
        &wp,
        &wp_goals,
        WantedAnalyses::BOTH,
    );
    let assumed: Vec<&serde_json::Value> = items
        .iter()
        .filter(|item| item["code"] == "UNPROVED_ASSUMPTION")
        .collect();
    assert_eq!(assumed.len(), 1, "{items:?}");
    assert_eq!(assumed[0]["function"], "target");
    assert_eq!(assumed[0]["frama_c_goal_name"], "Assertion 'open'");

    // The identity comes from the goal the loop judged, not from the finding.
    // Reporting the finding's own id here paired with nothing, since
    // GOAL_NOT_VALID reports the enriched one for the same goal.
    assert_eq!(assumed[0]["stable_goal_id"], "enriched-in-scope");
}

/// Shapes measured on 33.0 from a two-function file whose
/// `ensures \result == n + 1` sits on a function returning `n`. EVA disproves
/// the postcondition, WP then emits no goal for it, and `check` answered
/// `proved` with an empty `incomplete` over a clause Frama-C had already shown
/// false.
#[test]
fn a_clause_eva_disproved_is_a_gap_when_no_goal_covers_it() {
    let properties = json!([
        {"kind": "ensures", "descr": "ensures \\result == n + 1", "status": "invalid_under_hyp", "property": "#p4"},
        {"kind": "behavior", "descr": "default behavior", "status": "invalid_under_hyp", "property": "#p3"},
        {"kind": "requires", "descr": "requires n >= 0", "status": "valid", "property": "#p1"},
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &properties,
        &json!({"ok": true, "drained": true}),
        &json!([{"property": "#p1", "normalized_status": "valid"}]),
        WantedAnalyses::BOTH,
    );
    let flagged: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| i["code"] == "PROPERTY_DISPROVED")
        .map(|i| &i["property"])
        .collect();
    assert_eq!(
        flagged,
        vec![&json!("#p4"), &json!("#p3")],
        "the clause and the behavior rolling it up both report, on purpose: {items:?}"
    );
}

/// The pre-WP snapshot rule still holds. A clause with a goal behind it is the
/// goal loop's business, whatever the snapshot said, or every contracted
/// program would report the same defect twice from two directions.
#[test]
fn a_disproved_clause_with_a_goal_is_left_to_the_goal_loop() {
    let properties = json!([
        {"kind": "ensures", "descr": "ensures \\result == n", "status": "invalid_under_hyp", "property": "#p4"},
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &properties,
        &json!({"ok": true, "drained": true}),
        &json!([{"property": "#p4", "normalized_status": "unknown"}]),
        WantedAnalyses::BOTH,
    );
    assert!(
        !items.iter().any(|i| i["code"] == "PROPERTY_DISPROVED"),
        "{items:?}"
    );
    assert!(
        items.iter().any(|i| i["code"] == "GOAL_NOT_VALID"),
        "{items:?}"
    );
}

/// WP that has not finished cannot be read as WP that found nothing:
/// `fetchGoals` lists the goals that exist when it runs, and a goal still
/// queued is simply absent. Measured live, a run whose one unproved obligation
/// was still active returned five goals of seven, all valid.
#[test]
fn wp_still_working_is_a_gap() {
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &json!([]),
        &json!({"ok": true, "drained": false, "todo": 1, "active": 1}),
        &json!([]),
        WantedAnalyses::BOTH,
    );
    let still = items
        .iter()
        .find(|i| i["code"] == "WP_STILL_RUNNING")
        .unwrap_or_else(|| panic!("{items:?}"));
    assert_eq!(still["todo"], 1);
    assert_eq!(still["active"], 1);
}

#[test]
fn a_drained_wp_run_is_not_a_gap() {
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &json!([]),
        &json!({"ok": true, "drained": true, "todo": 0, "active": 0}),
        &json!([]),
        WantedAnalyses::BOTH,
    );
    assert!(items.is_empty(), "{items:?}");
}

#[test]
fn check_distinguishes_failed_and_completed_isolated_wp_processes() {
    let failed = json!({"success": false, "exit_code": 1, "proved_goals": 6, "total_goals": 6});
    let timed_out = json!({"success": false, "exit_code": null});
    let missing_counts = json!({"success": true, "exit_code": 0, "proved_goals": null, "total_goals": null});
    for (attempts, code) in [
        (json!([failed, timed_out]), "WP_NOT_RUN"),
        (json!([failed, missing_counts]), "WP_ISOLATED_GOALS_UNAVAILABLE"),
    ] {
        let items = check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &json!([{"kind": "lemma", "status": "unknown", "property": "#p1"}]),
            &json!({"frama_c_options": {"mode": "isolated-cli-retry"}, "wp_attempts": attempts}),
            &serde_json::Value::Null,
            WantedAnalyses::BOTH,
        );
        assert_eq!(items.len(), 1, "{items:?}");
        assert_eq!(items[0]["code"], code, "{items:?}");
        if code == "WP_ISOLATED_GOALS_UNAVAILABLE" {
            assert_eq!(items[0]["failed_attempts"], 1);
            assert_eq!(items[0]["attempt_counts"].as_array().unwrap().len(), 1);
            assert!(items[0]["attempt_counts"][0]["open_goals"].is_null());
        }
    }
}

#[test]
fn an_isolated_check_recommends_socket_wp_with_the_proof_settings() {
    let wp = json!({
        "frama_c_options": {"mode": "isolated-cli-retry"},
        "effective_wp_config": {
            "functions": ["f"],
            "model": "Typed+cast",
            "provers": {"requested": ["qed"]},
            "prop": {"requested": "@ensures"},
            "timeout_seconds": {"effective": 5},
            "parallel": {"effective": 2},
            "steps": 10,
            "smoke": {"effective": true},
        }
    });
    let next = check_next_call(NextCallInputs {
        backend_diagnosis: &serde_json::Value::Null,
        anomaly_left_goals_unjudged: false,
        eva_alarms: &serde_json::Value::Null,
        wp: &wp,
        wp_goals: &serde_json::Value::Null,
        incomplete: &[],
        wanted: WantedAnalyses::BOTH,
        function: Some("f"),
    });
    assert_eq!(next["tool"], "run_wp");
    assert_eq!(next["args"], json!({
        "functions": ["f"], "model": "Typed+cast", "prop": "@ensures",
        "timeout": 5, "par": 2, "steps": 10, "smoke": true,
    }));
}

/// EVA swallows its own abort. "Eva not started because globals initialization
/// is not computable" leaves the compute request successful and the alarm list
/// empty, which reads as a clean run unless the state is looked at.
#[test]
fn an_aborted_eva_run_is_not_a_run() {
    for state in ["aborted", "not_computed", "computing"] {
        let items = check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"computation_state": state}),
            &json!([]),
            &json!({"ok": true, "drained": true}),
            &json!([]),
            WantedAnalyses::BOTH,
        );
        let gap = items
            .iter()
            .find(|i| i["code"] == "EVA_NOT_RUN")
            .unwrap_or_else(|| panic!("{state}: {items:?}"));
        assert!(gap["error"].as_str().is_some_and(|e| e.contains(state)), "{gap}");
    }

    // And the finished state is not one.
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"computation_state": "computed"}),
        &json!([]),
        &json!({"ok": true, "drained": true}),
        &json!([]),
        WantedAnalyses::BOTH,
    );
    assert!(items.is_empty(), "{items:?}");
}

/// Not restricted to contract kinds. An allowlist would go silent on whichever
/// `propKind` nobody enumerated, so a disproved statement contract with no goal
/// behind it reports like any other.
#[test]
fn a_disproved_property_of_any_kind_is_a_gap() {
    for kind in ["code_contract", "type_invariant", "global_invariant", "instance"] {
        let properties = json!([
            {"kind": kind, "descr": "something Frama-C disproved", "status": "invalid", "property": "#p9"}
        ]);
        let items = check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &properties,
            &json!({"ok": true, "drained": true}),
            &json!([]),
            WantedAnalyses::BOTH,
        );
        assert!(
            items.iter().any(|i| i["code"] == "PROPERTY_DISPROVED"),
            "kind {kind} went unreported: {items:?}"
        );
    }
}

/// An axiom is licence, not proof. WP assumes it everywhere and never asks
/// whether it holds, so `considered_valid` has to be reported as the
/// assumption it is rather than counted as a discharged property.
#[test]
fn an_externally_assumed_property_is_a_gap() {
    let properties = json!([
        {"kind": "axiom", "descr": "axiom bogus", "status": "considered_valid", "property": "#p1"},
        {"kind": "axiomatic", "descr": "axiomatic Block", "status": "valid", "property": "#p2"},
        {"kind": "check_lemma", "descr": "check lemma ok", "status": "valid", "property": "#p3"},
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &properties,
        &json!({"ok": true, "drained": true}),
        &json!([]),
        WantedAnalyses::BOTH,
    );
    let assumed: Vec<&str> = items
        .iter()
        .filter(|i| i["code"] == "ASSUMED_VALID")
        .map(|i| i["property"].as_str().unwrap_or("?"))
        .collect();
    assert_eq!(
        assumed,
        ["#p1"],
        "only the axiom is assumed; its enclosing axiomatic is plain valid and \
         a check lemma is discharged, so neither may report: {items:?}"
    );
}

/// An assumption with a WP goal behind it reports on both channels, and that
/// is the intended answer rather than an oversight. The two say different
/// things: the goal says WP could not close it, the assumption says WP was
/// licensed not to try. Suppressing either would drop half the story.
#[test]
fn an_assumed_property_with_a_goal_reports_on_both_channels() {
    let properties = json!([
        {"kind": "axiom", "descr": "axiom bogus", "status": "considered_valid", "property": "#p1"},
    ]);
    let codes = |goal_status: &str| {
        check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &properties,
            &json!({"ok": true, "drained": true}),
            &json!([{"property": "#p1", "normalized_status": goal_status}]),
            WantedAnalyses::BOTH,
        )
        .iter()
        .map(|item| item["code"].as_str().unwrap_or("?").to_string())
        .collect::<Vec<_>>()
    };
    assert_eq!(codes("valid"), vec!["ASSUMED_VALID"]);
    assert_eq!(codes("unknown"), vec!["ASSUMED_VALID", "GOAL_NOT_VALID"]);
}

/// The fallback recommendation has to distinguish "nothing to target" from
/// "nothing wrong". An axiom leaves every goal valid, so neither the alarm nor
/// the goal path offers a call, and the old wording read as all clear next to
/// a verdict of incomplete naming that axiom.
// The gap names the half of the check it is about. run_wp generates WP's own
// RTE guards for every main-instance run, so a load with rte off still gets
// runtime-error goals; EVA ran before them and its alarms do not cover them.
// Saying both were excluded told a caller to discard a WP verdict that is
// sound, and it was only ever true while the kernel's -rte at load was the
// single source of these annotations.
#[test]
fn the_rte_gap_says_which_half_of_the_check_it_is_about() {
    let gaps = |wp: serde_json::Value, wanted| {
        check_incomplete_items(
            Some(false),
            &json!({"status": "success"}),
            &json!({"status": "success"}),
            &json!({"status": "success"}),
            &wp,
            &json!([]),
            wanted,
        )
        .into_iter()
        .find(|item| item["code"] == "RTE_DISABLED")
        .map(|item| item["reason"].as_str().unwrap_or_default().to_string())
        .expect("a load with rte off always leaves an RTE gap")
    };

    let guarded = gaps(
        json!({"status": "success", "effective_wp_config": {"rte": true}}),
        WantedAnalyses::BOTH,
    );
    assert!(guarded.contains("EVA's alarms exclude"), "{guarded}");
    assert!(guarded.contains("goals do cover them"), "{guarded}");

    // WP not asked for, so nothing generated the guards and the wider reading
    // is the true one.
    let unguarded = gaps(
        json!({"status": "success", "effective_wp_config": {"rte": true}}),
        WantedAnalyses { eva: true, wp: false },
    );
    assert!(unguarded.contains("absence of alarms/goals"), "{unguarded}");

    // WP ran but reported no RTE obligations, which is the same reading.
    let no_guards = gaps(
        json!({"status": "success", "effective_wp_config": {"rte": false}}),
        WantedAnalyses::BOTH,
    );
    assert!(no_guards.contains("absence of alarms/goals"), "{no_guards}");
}

#[test]
fn the_fallback_recommendation_names_what_is_blocking() {
    assert_eq!(
        check_blocked_reason(&[]),
        "EVA and WP did not report an immediate non-valid target."
    );
    assert_eq!(
        check_blocked_reason(&[json!({"code": "ASSUMED_VALID"})]),
        "No non-valid alarm or goal to target, but one gap still blocks a \
         proved verdict: ASSUMED_VALID."
    );
    assert_eq!(
        check_blocked_reason(&[
            json!({"code": "RTE_DISABLED"}),
            json!({"code": "ASSUMED_VALID"}),
        ]),
        "No non-valid alarm or goal to target, but several gaps still block a \
         proved verdict: RTE_DISABLED, ASSUMED_VALID."
    );
}

/// Dead code stays PROPERTY_DEAD under either disproved status. Reporting the
/// `invalid_under_hyp` case as a disproved clause would be the same
/// fail-closed answer under a name that sends the reader looking for a
/// contract.
#[test]
fn dead_code_is_property_dead_under_both_disproved_statuses() {
    for status in ["invalid", "invalid_under_hyp"] {
        let properties = json!([
            {"kind": "reachable", "descr": "reachability of stmt 7", "status": status, "property": "#p7"}
        ]);
        let items = check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &properties,
            &json!({"ok": true, "drained": true}),
            &json!([]),
            WantedAnalyses::BOTH,
        );
        let codes: Vec<&serde_json::Value> = items.iter().map(|i| &i["code"]).collect();
        assert_eq!(codes, vec![&json!("PROPERTY_DEAD")], "status {status}");
    }
}

/// Pending is todo plus active, and a payload that is not an object yields
/// None so the caller reports an unknown rather than a clean drain.
#[test]
fn pending_wp_tasks_counts_queued_and_running() {
    assert_eq!(
        wp_pending_task_count(&json!({"todo": 2, "active": 1, "done": 9})),
        Some(3)
    );
    assert_eq!(
        wp_pending_task_count(&json!({"todo": 0, "active": 0, "done": 9})),
        Some(0)
    );
    assert_eq!(wp_pending_task_count(&json!([])), None);

    // Summing whatever happens to be present would read an error object, or a
    // payload whose field names moved, as nothing pending. That is the one
    // answer this must never guess at.
    assert_eq!(wp_pending_task_count(&json!({})), None);
    assert_eq!(wp_pending_task_count(&json!({"error": "boom"})), None);
    assert_eq!(wp_pending_task_count(&json!({"todo": 1})), None);
    assert_eq!(wp_pending_task_count(&json!({"todo": null, "active": 0})), None);
}

/// A discharged alarm, and one nobody attempted, are not gaps. `noresult` is
/// Frama-C's never_tried, and first_alarm_next_call skips it too, so reporting
/// it would produce an item with no actionable next call.
#[test]
fn discharged_and_never_tried_alarms_are_not_gaps() {
    for status in [
        "valid",
        "considered_valid",

        // Proved, under hypotheses. An assumption to own, not an undischarged
        // alarm.
        "valid_under_hyp",
        // Dead code is reported as PROPERTY_DEAD instead.
        "valid_but_dead",
        "unknown_but_dead",
        "noresult",
    ] {
        let properties = json!([
            {"kind": "assert", "descr": "assert rte: mem_access: p;", "status": status, "property": "#p1"}
        ]);
        let items = check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &properties,
            &json!({"ok": true}),
            &json!([]),
            WantedAnalyses::BOTH,
        );
        assert!(
            !items.iter().any(|i| i["code"] == "ALARM_NOT_VALID"),
            "status {status} must not be reported as a gap"
        );
    }
}

/// Shapes measured on `tests/fixtures/abs-int-buggy.c` with Frama-C 33.0. Every
/// finding `check` produced there was a false one, and the file's only real bug
/// was reported nowhere: the overflow alarm carries `invalid_under_hyp`, which
/// the status filter did not accept, while three goals WP had proved were
/// demoted to `GOAL_NOT_VALID` by their dead property.
#[test]
fn check_names_the_real_alarm_and_separates_dead_code() {
    let properties = json!([
        {"kind": "assert", "descr": "assert rte: signed_overflow: -2147483647 <= x;",
         "status": "invalid_under_hyp", "property": "#p1", "vacuous": false},
        {"kind": "reachable", "descr": "reachability of function abs_int",
         "status": "invalid", "property": "#p2", "vacuous": false},
        {"kind": "ensures", "descr": "ensures \\result >= 0",
         "status": "valid_but_dead", "property": "#p3", "vacuous": true},
    ]);
    let wp_goals = json!([
        {"frama_c_goal_name": "Assigns nothing", "goal_kind": "spec", "stable_goal_id": "sg_a",
         "normalized_status": "valid", "normalized_property_status": "valid_but_dead",
         "counts_as_progress": false, "vacuous": true},
        {"frama_c_goal_name": "Post-condition", "goal_kind": "spec", "stable_goal_id": "sg_b",
         "normalized_status": "unknown", "normalized_property_status": "unknown",
         "counts_as_progress": false, "vacuous": false},
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &properties,
        &json!({"ok": true}),
        &wp_goals,
        WantedAnalyses::BOTH,
    );
    let items_with_code = |code: &str| -> Vec<&serde_json::Value> {
        items.iter().filter(|i| i["code"] == code).collect()
    };

    let alarms = items_with_code("ALARM_NOT_VALID");
    assert_eq!(alarms.len(), 1, "{items:?}");
    assert!(
        alarms[0]["descr"]
            .as_str()
            .is_some_and(|descr| descr.contains("signed_overflow")),
        "the alarm has to name the bug, not just make the verdict incomplete: {items:?}"
    );

    // The disproved reachability property and the proved-but-dead goal, and not
    // the `valid_but_dead` contract clause, which is the same property the goal
    // loop already reports.
    let dead = items_with_code("PROPERTY_DEAD");
    assert_eq!(dead.len(), 2, "{items:?}");
    assert_eq!(dead[0]["property"], json!("#p2"));
    assert_eq!(dead[1]["stable_goal_id"], json!("sg_a"));
    assert_eq!(dead[1]["property_status"], json!("valid_but_dead"));

    // Only the goal WP actually failed to prove.
    let goals = items_with_code("GOAL_NOT_VALID");
    assert_eq!(goals.len(), 1, "{items:?}");
    assert_eq!(goals[0]["stable_goal_id"], json!("sg_b"));
}

/// An undischarged lemma has to be loud whatever its status, including
/// `noresult`. No WP goal covers it here, which is what a run scoped to one
/// function leaves behind, so the property alone decides. Every other property
/// kind treats `noresult` as "nothing to say".
#[test]
fn unproved_lemma_is_a_gap_at_every_status() {
    let items_for = |status: &str| {
        let properties = json!([
            {"kind": "lemma", "descr": "lemma unprovable", "status": status, "property": "#p1"}
        ]);
        check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &properties,
            &json!({"ok": true}),
            &json!([]),
            WantedAnalyses::BOTH,
        )
    };

    for status in ["never_tried", "noresult", "unknown", "invalid"] {
        let items = items_for(status);
        assert!(
            items.iter().any(|i| i["code"] == "LEMMA_NOT_PROVED"),
            "status {status} must be reported: {items:?}"
        );
    }

    let items = items_for("valid");
    assert!(
        !items.iter().any(|i| i["code"] == "LEMMA_NOT_PROVED"),
        "a proved lemma is not a gap: {items:?}"
    );
}

/// The sequent is what want=vc is for: an agent should see the
/// hypothesis WP could not discharge the goal under, not a goal name. Shape
/// taken from a live 33.0 run of `abs-int-buggy.c`, where the overflow goal is
/// reachable only in the `x < 0` branch, which is exactly the negation bug.
#[test]
fn sequent_renders_hypotheses_above_the_goal() {
    let raw_vc_text = json!({
        "hypotheses": [
            {"kind": "type", "formula": "(is_sint32 x_0)"},
            {
                "kind": "have",
                "formula": "x_0<0",
                "sid": 2,
                "loc": {"file": "tests/fixtures/abs-int-buggy.c", "line": 10, "col": 7},
                "description": "Then"
            }
        ],
        "goal": "-2147483647<=x_0"
    });
    let sequent = render_sequent(&raw_vc_text);

    let (above, below) = sequent
        .split_once("\n---")
        .expect("a separator line divides hypotheses from the goal");
    assert!(above.contains("is_sint32 x_0"), "{sequent}");
    assert!(above.contains("x_0<0"), "{sequent}");
    assert!(above.contains("line 10"), "hypothesis needs its source line: {sequent}");
    assert!(above.contains("Then"), "and which branch it came from: {sequent}");
    assert!(below.contains("goal  -2147483647<=x_0"), "{sequent}");
    assert!(
        !below.contains("x_0<0"),
        "the goal half must not repeat a hypothesis: {sequent}"
    );

    // These are WP terms with mangled names, and an agent that pastes them back
    // into the C file will produce nonsense, so the rendering says so.
    assert!(sequent.starts_with("WP terms, not source ACSL"), "{sequent}");

    // A formula carrying a newline goes on one line, or the rest of it would
    // land below the separator and read as part of the goal.
    let wrapped = render_sequent(&json!({
        "hypotheses": [{"kind": "have", "formula": "a > 0 &&\n  b > 0"}],
        "goal": "a + b > 0"
    }));
    let (above, below) = wrapped.split_once("\n---").expect("separator");
    assert!(above.contains("a > 0 && b > 0"), "{wrapped}");

    // Everything under the separator is the goal line and nothing else, which a
    // substring check could not tell apart here: the goal contains "b > 0".
    assert_eq!(
        below.lines().skip(1).collect::<Vec<_>>(),
        vec!["  goal  a + b > 0"],
        "{wrapped}"
    );
}

/// A VC with nothing above the line still renders, rather than emitting a bare
/// separator with no goal under it.
#[test]
fn sequent_renders_without_hypotheses() {
    let sequent = render_sequent(&json!({"hypotheses": [], "goal": "\\true"}));
    assert!(sequent.contains("goal  \\true"), "{sequent}");
    assert!(sequent.contains("---"), "{sequent}");
}

/// One failing VC as getVcDetails shapes it, plus its goal, run through the
/// same fold get_wp_goals applies. `names` is the clause's property_names:
/// empty for a clause the source never named.
fn enriched_vc(names: &[&str], status: &str, goal_formula: serde_json::Value) -> serde_json::Value {
    let mut vcs = vec![json!({
        "wpo_id": "wpo_1",
        "goal": goal_formula,
        "hypotheses": [{"kind": "type", "formula": "(is_sint32 x_0)"}],
        "clause": {
            "kind": "ensures",
            "property_names": names,
            "behavior": "default!",
            "loc": {"line": 3}
        },
    })];
    let mut goal = json!({
        "wpo_id": "wpo_1",
        "status": status,
        "normalized_status": status,
        "source_location": {"line": 3},
    });

    // As the caller leaves it: classified before the fold, which only copies.
    if goal_needs_failure_classification(&goal) {
        goal["failure_classification"] =
            frama_c_mcp::mcp::server::wpclass::goal_classification_with_own_advice(
                &goal,
                Some("f"),
            );
    }
    let goals = std::collections::HashMap::from([("wpo_1".to_string(), goal)]);
    analysis::enrich_vcs_with_goals(&mut vcs, None, "f", &goals);
    vcs.remove(0)
}

/// A named failing clause is reported by its ACSL name, an unnamed one by its
/// kind and line, and an unknown is not read as a timeout. The sequent is
/// there, so the next step is to read it, and what a missing fact is called is
/// pinned: a hypothesis, never a diagnosis.
#[test]
fn triage_names_the_clause_and_reads_unknown_as_unknown() {
    let named = enriched_vc(&["named_post"], "unknown", json!("x_0<y_0"));
    let triage = &named["triage"];
    assert_eq!(triage["clause"]["kind"], "ensures", "{named}");
    assert_eq!(triage["clause"]["name"], "named_post", "{named}");
    assert_eq!(triage["clause"]["line"], 3, "{named}");
    assert!(
        triage.get("locate").is_none(),
        "a named clause needs no locator: {named}"
    );
    assert_eq!(triage["status"], "unknown", "{named}");
    assert_eq!(triage["sequent_available"], true, "{named}");
    assert_eq!(triage["next"], "read_sequent", "{named}");

    // The fields detail mode already carried are untouched, and the
    // classification is the existing one rather than a second opinion.
    assert!(
        named["sequent"].as_str().unwrap().contains("goal  x_0<y_0"),
        "{named}"
    );
    assert_eq!(named["related_acsl_clause"]["kind"], "ensures", "{named}");
    assert_eq!(named["source_location"]["line"], 3, "{named}");
    assert_eq!(
        named["failure_classification"]["category"], "prover_unknown",
        "{named}"
    );

    let unnamed = enriched_vc(&[], "timeout", json!("x_0<y_0"));
    let triage = &unnamed["triage"];
    assert!(triage["clause"]["name"].is_null(), "{unnamed}");
    assert_eq!(triage["locate"], "kind_and_line", "{unnamed}");
    assert_eq!(triage["status"], "timeout", "{unnamed}");
    assert_eq!(
        unnamed["failure_classification"]["failure_kind"], "prover_timeout",
        "{unnamed}"
    );
}

/// Statuses other than timeout/unknown/failed are reported exactly as the goal
/// carries them, not folded into unknown.
#[test]
fn triage_status_is_the_normalized_status_verbatim() {
    for status in ["invalid", "cancelled", "vacuous_valid", "stepout"] {
        let vc = enriched_vc(&["named_post"], status, json!("x_0<y_0"));
        assert_eq!(vc["triage"]["status"], status, "{vc}");
    }
}

/// With no goal formula there is no sequent to read, so `next` points at the
/// printed VC or the annotation, and a failure keeps its own status.
#[test]
fn triage_gives_a_fallback_when_the_sequent_is_unavailable() {
    let vc = enriched_vc(&["named_post"], "failed", json!(null));
    let triage = &vc["triage"];
    assert_eq!(triage["sequent_available"], false, "{vc}");
    assert_eq!(triage["status"], "failed", "{vc}");
    assert_eq!(triage["next"], "read_wp_print_or_annotation", "{vc}");
    // Static guidance: no call that could drop scope or loop on itself.
    assert!(
        triage.get("next_step").is_none() && triage["next"].is_string(),
        "{vc}"
    );

    // A blank formula is unavailable too, not an empty sequent.
    let blank = enriched_vc(&["named_post"], "unknown", json!("  "));
    assert_eq!(blank["triage"]["sequent_available"], false, "{blank}");
}

/// A proved VC pays nothing for any of this.
#[test]
fn triage_is_absent_on_a_proved_vc() {
    let vc = enriched_vc(&["named_post"], "valid", json!("x_0<y_0"));
    assert!(vc.get("triage").is_none(), "{vc}");
    assert!(vc.get("failure_classification").is_none(), "{vc}");
}

/// `getProvers` answers `Name:Version` on 33.0, so a requested `alt-ergo` has
/// to match `Alt-Ergo:2.6.3`. Getting this wrong is silent and total: nothing
/// matches, every prover is deselected, and WP returns goals as `noresult`
/// rather than failing. Observed while writing it, with a rule that compared
/// the text after the last colon and so matched on `2.6.3`.
#[test]
fn prover_names_match_versioned_identifiers() {
    for (requested, id, selects) in [
        ("alt-ergo", "Alt-Ergo:2.6.3", true),
        ("Alt-Ergo", "Alt-Ergo:2.6.3", true),
        ("why3:alt-ergo", "Alt-Ergo:2.6.3", true),
        ("alt-ergo:2.6.3", "Alt-Ergo:2.6.3", true),
        ("why3:alt-ergo:2.6.3", "Alt-Ergo:2.6.3", true),
        ("z3", "Z3:4.16.0", true),
        ("alt-ergo", "Z3:4.16.0", false),
        ("2.6.3", "Alt-Ergo:2.6.3", false),
        ("cvc5", "Z3:4.16.0", false),
        // A named version means that version, not every build of the prover.
        ("alt-ergo:2.4.3", "Alt-Ergo:2.6.3", false),
    ] {
        assert_eq!(
            prover_id_matches(requested, id),
            selects,
            "{requested} against {id}"
        );
    }
}

/// Every requested prover has to match, not just one of them.
///
/// A mixed list used to run on the provers that matched and switch the rest
/// off in silence, while effective_wp_config still listed the whole request,
/// so a proof was attributed to a prover that never ran.
#[test]
fn a_prover_that_matches_nothing_is_named_even_beside_one_that_matches() {
    let ids = ["Alt-Ergo:2.6.3", "CVC4:1.8", "Z3:4.8.12"];
    let request = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();

    assert_eq!(unmatched_provers(&request(&["alt-ergo", "cvc5"]), &ids), ["cvc5"]);
    assert_eq!(unmatched_provers(&request(&["cvc5"]), &ids), ["cvc5"]);
    assert!(unmatched_provers(&request(&["alt-ergo", "z3"]), &ids).is_empty());
    assert!(unmatched_provers(&request(&["why3:Alt-Ergo:2.6.3"]), &ids).is_empty());
}

/// A lemma is judged by its WP goals, and by all of them. `check` snapshots the
/// property table before WP runs, so the property still reads `never_tried`
/// after WP has proved the lemma; and a lemma split across goals must not read
/// as discharged because the first part happens to be valid.
#[test]
fn lemma_is_judged_by_every_goal_that_covers_it() {
    let lemma = json!([
        {"kind": "lemma", "descr": "lemma split", "status": "never_tried", "property": "#p1"}
    ]);
    let gap = |wp_goals: serde_json::Value| -> bool {
        check_incomplete_items(
            Some(true),
            &json!({"ok": true}),
            &json!({"ok": true}),
            &lemma,
            &json!({"ok": true}),
            &wp_goals,
            WantedAnalyses::BOTH,
        )
        .iter()
        .any(|item| item["code"] == "LEMMA_NOT_PROVED")
    };

    // Proved, even though the pre-WP property snapshot says never_tried.
    assert!(!gap(json!([
        {"property": "#p1", "normalized_status": "valid", "counts_as_progress": true}
    ])));
    // Split, one part open. Taking the first match would have called this done.
    assert!(gap(json!([
        {"property": "#p1", "normalized_status": "valid", "counts_as_progress": true},
        {"property": "#p1", "normalized_status": "unknown", "counts_as_progress": false},
    ])));
    // No goal covers it, so nothing attempted it and the property decides.
    assert!(gap(json!([
        {"property": "#p9", "normalized_status": "valid", "counts_as_progress": true}
    ])));
}

/// `vacuous` covers two different findings and they must not be conflated. A
/// `_but_dead` property is unreachable code, which `check` reports as
/// `PROPERTY_DEAD` and which needs no fix advice.
/// `valid_under_false_hypothesis` is a proof that leaned on an impossible
/// hypothesis, the shape a call precondition takes when the caller cannot
/// satisfy it, and it does need a `failure_classification`.
#[test]
fn dead_property_and_false_hypothesis_are_different_findings() {
    let goal = |property_status: &str, vacuous: bool| {
        json!({
            "normalized_status": "valid",
            "normalized_property_status": property_status,
            "vacuous": vacuous,
        })
    };
    let dead = goal("valid_but_dead", true);
    let false_hypothesis = goal("valid_under_false_hypothesis", true);
    let proved = goal("valid", false);

    assert!(property_is_dead(&dead));
    assert!(!property_is_dead(&false_hypothesis));
    assert!(!property_is_dead(&proved));

    assert!(!goal_needs_failure_classification(&dead));
    assert!(goal_needs_failure_classification(&false_hypothesis));
    assert!(!goal_needs_failure_classification(&proved));
}

/// The retry predicate decides whether a failed connect is worth another
/// attempt. Retrying the wrong error class is how a dead Frama-C turns into a
/// ten second hang, and not retrying the right one is the flake it was written
/// for.
#[test]
fn only_a_refused_or_missing_socket_is_worth_retrying() {
    use std::io::ErrorKind;

    let io_error = |kind| FramaCError::Io(std::io::Error::new(kind, "probe"));

    assert!(socket_not_listening_yet(&io_error(ErrorKind::ConnectionRefused)));
    assert!(socket_not_listening_yet(&io_error(ErrorKind::NotFound)));
    assert!(frama_c_mcp::mcp::proc::socket_refused(&io_error(ErrorKind::ConnectionRefused)));
    assert!(!frama_c_mcp::mcp::proc::socket_refused(&io_error(ErrorKind::NotFound)));

    // A socket that answered and then broke is not a startup race: the server
    // has already taken this client, so reconnecting waits forever.
    assert!(!socket_not_listening_yet(&io_error(ErrorKind::ConnectionReset)));
    assert!(!socket_not_listening_yet(&io_error(ErrorKind::PermissionDenied)));
    assert!(!socket_not_listening_yet(&FramaCError::ConnectTimeout));
}

/// A socket that refuses has to be retried until the deadline, not reported on
/// the first attempt.
///
/// This is the whole defense against the startup race: the path appears at
/// bind and refuses until listen, so a connect that gives up on the first
/// ECONNREFUSED turns a normal startup into a failed one about one run in ten.
/// Nothing downstream can catch that regression. The retry either absorbs the
/// refusal, in which case the run is indistinguishable from a healthy one, or
/// it does not, in which case some test fails somewhere for a reason that
/// reads like whatever it was testing.
///
/// So the deadline is the observable: reaching it proves the loop kept trying,
/// and the message proves it reached the timeout rather than a raw io error.
///
/// The give-up message is asserted to name the refusal, not only the timeout.
/// A missing path is retried by the same predicate and produces the same
/// "never listened" text, so a timeout assertion alone passes just as green
/// when the setup below stops leaving a socket behind, and the case this test
/// is named for would go uncovered without anything turning red.
#[tokio::test]
async fn a_refused_socket_is_retried_until_the_deadline() {
    use std::sync::Arc;
    use tokio::sync::RwLock;

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("refuses.sock");

    // Binding and dropping leaves the path in place with nothing behind it,
    // which is what the kernel answers ECONNREFUSED for. That is the same state
    // Frama-C is in between bind and listen.
    drop(tokio::net::UnixListener::bind(&socket).unwrap());

    let mut child = tokio::process::Command::new("sleep")
        .arg("30")
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let timeout = Duration::from_millis(300);
    let started = std::time::Instant::now();
    let error = frama_c_mcp::mcp::proc::connect_when_listening(
        &socket,
        Arc::new(RwLock::new(frama_c_mcp::state::SessionState::default())),
        &mut child,
        timeout,
    )
    .await;
    let Err(error) = error else {
        panic!("connected to a path nothing is listening on");
    };

    assert!(
        started.elapsed() >= timeout,
        "gave up after {:?}, so the refusal was not retried",
        started.elapsed()
    );
    assert!(
        error.contains("never listened"),
        "unexpected give-up reason: {error}"
    );
    assert!(
        error.contains("Connection refused"),
        "the path was not refusing, so the refusal was never exercised: {error}"
    );
}

/// `inconsistent` is the one propStatus value nothing matched, so it fell
/// through every branch and reported nothing at all. It has to win over the
/// branches below it: a contradiction is not an undischarged lemma, and calling
/// it one would name the wrong defect.
///
/// The row is a lemma because that is the branch that actually competes.
/// `property_is_unproved_lemma` takes any lemma row whose status is not valid
/// when no goal covers it, so an `inconsistent` lemma reaches it. Asserting
/// against `PROPERTY_DISPROVED` instead looked like it pinned the order and did
/// not: that predicate matches only the invalid statuses, so it cannot fire on
/// this row from any position in the chain.
#[test]
fn contradicting_emitters_are_their_own_finding() {
    let properties = json!([
        {"kind": "lemma", "descr": "two emitters disagree", "status": "inconsistent", "property": "#p4"}
    ]);
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &properties,
        &json!({"ok": true, "drained": true}),
        &json!([]),
        WantedAnalyses::BOTH,
    );

    let found: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| i["code"] == "PROPERTY_INCONSISTENT")
        .collect();
    assert_eq!(found.len(), 1, "{items:?}");
    assert_eq!(found[0]["status"], "inconsistent");
    assert!(
        !items.iter().any(|i| i["code"] == "LEMMA_NOT_PROVED"),
        "a contradiction reported as an undischarged lemma names the wrong defect: {items:?}"
    );
}

/// Liveness has to be decided from the pid, since the live registry is empty
/// after a restart and would call every sandbox dead.
#[test]
fn process_liveness_is_read_from_the_pid() {
    assert!(
        process_is_alive(std::process::id()),
        "the test process is alive by construction"
    );

    // Signal 0 to pid 0 asks about the caller's whole process group, which is
    // alive, so an unset pid has to be rejected before the syscall.
    assert!(!process_is_alive(0));

    // The metadata is JSON on disk, so the pid is whatever it says. Past
    // `pid_t::MAX` the cast wraps negative, and a negative pid addresses a
    // process group.
    assert!(!process_is_alive(u32::MAX));

    // A reaped child is the case this exists for: an aborted run leaves a
    // sandbox record whose Frama-C is gone.
    let mut child = std::process::Command::new("true")
        .spawn()
        .expect("spawn a process that exits immediately");
    let pid = child.id();
    child.wait().expect("reap it");
    assert!(
        !process_is_alive(pid),
        "a reaped pid {pid} still read as alive"
    );
}

/// `kill_sandbox` negates the pid to address a process group, so a zero pid
/// would become `kill(0, SIGKILL)`: every process in this server's own group,
/// this server included. The pid arrives from `child.id().unwrap_or(0)` and
/// from JSON on disk, so the guard is load-bearing rather than defensive.
///
/// The target is computed apart from the signal for exactly this reason. The
/// live cleanup path calls `kill_sandbox` with no liveness check in front of
/// it, so asserting on `process_is_alive` would have tested a predicate that
/// path never consults.
#[test]
fn a_kill_target_is_a_group_only_when_the_group_is_ours() {
    // Nothing signallable, so nothing is signalled.
    assert_eq!(sandbox_kill_target(0, Some(0)), None);
    assert_eq!(sandbox_kill_target(u32::MAX, None), None);
    assert_eq!(sandbox_kill_target(libc::pid_t::MAX as u32 + 1, None), None);

    // Leads the group named after it: the group goes, why3server with it.
    assert_eq!(sandbox_kill_target(5, Some(5)), Some(-5));

    // Belongs to somebody else's group, which is what a record written before
    // the spawn change looks like. Only the process is signalled.
    assert_eq!(sandbox_kill_target(5, Some(1)), Some(5));
    assert_eq!(sandbox_kill_target(5, None), Some(5));
}

/// The group kill reaps a descendant, and the pid kill does not.
///
/// This is the part of the why3server fix that is ours: Frama-C's why3server
/// runs in Frama-C's group, and the question for this code is only whether it
/// signals the group or the process. Asserting that through Frama-C needs a
/// proof racing a delete, which the blocking harness cannot express, so the
/// shapes are reproduced with `sh`: a leader in its own group with a child in
/// the same group.
#[test]
fn a_group_kill_reaps_a_descendant_and_a_pid_kill_does_not() {
    use std::io::BufRead;
    use std::os::unix::process::CommandExt;

    // Prints its background child's pid, then waits, so both stay alive.
    let spawn_pair = || {
        let mut leader = std::process::Command::new("sh")
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdout(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn group leader");
        let mut line = String::new();
        std::io::BufReader::new(leader.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("read child pid");
        let child: u32 = line.trim().parse().expect("child pid");
        (leader, child)
    };
    let dead_within = |pid: u32, secs: u64| {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        while process_is_alive(pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        !process_is_alive(pid)
    };

    // The group: leader and descendant both go.
    let (mut leader, child) = spawn_pair();
    let leader_pid = leader.id();
    kill_sandbox("group", leader_pid, Some(leader_pid));
    let _ = leader.wait();
    assert!(dead_within(leader_pid, 5), "group kill spared the leader");
    assert!(
        dead_within(child, 5),
        "group kill spared the descendant {child}, which is the why3server case"
    );

    // The pid alone: the descendant survives, which is the bug this replaced.
    let (mut leader, child) = spawn_pair();
    let leader_pid = leader.id();
    kill_sandbox("pid-only", leader_pid, Some(leader_pid + 1));
    let _ = leader.wait();
    assert!(dead_within(leader_pid, 5), "pid kill spared the leader");
    assert!(
        process_is_alive(child),
        "pid kill was expected to spare the descendant {child}, so the two cases do not differ"
    );
    unsafe { libc::kill(child as libc::pid_t, libc::SIGKILL) };
}

/// The canary's criteria, without a Frama-C.
///
/// They decide whether an install is trustworthy, and until now the only
/// thing exercising them was a 35-second stdio test that needs a working
/// Frama-C: they were untested on exactly the broken install they exist for.
/// Both functions are pure over one check payload, so the cases below are the
/// payloads a broken backend produces.
#[test]
fn canary_criteria_judge_the_reason_rather_than_the_verdict() {
    let alarm = serde_json::json!({
        "code": "ALARM_NOT_VALID",
        "descr": "assert rte: signed_overflow: -x <= 2147483647",
    });
    let dead = serde_json::json!({"code": "PROPERTY_DEAD", "descr": "unreachable"});
    let wp_dead = serde_json::json!({"code": "WP_NOT_RUN", "descr": "no prover"});

    // The pair a healthy install produces.
    assert_eq!(
        buggy_fixture_reason("incomplete", &[alarm.clone(), dead.clone()], &["ALARM_NOT_VALID", "PROPERTY_DEAD"]),
        None
    );
    assert_eq!(fixed_fixture_reason("proved", &[], &[]), None);

    // A verdict-only check passes both of these, which is why the reason is
    // what gets judged. The buggy fixture reaches "incomplete" from dead-code
    // demotion alone while the overflow alarm is missing entirely, and that is
    // measured history in this repo rather than a hypothetical.
    let reason = buggy_fixture_reason("incomplete", std::slice::from_ref(&dead), &["PROPERTY_DEAD"])
        .expect("an incomplete verdict with no alarm must not pass");
    assert!(reason.contains("signed_overflow"), "{reason}");

    // The alarm has to be the right one. An ALARM_NOT_VALID for some other
    // property says nothing about whether the overflow is still caught.
    let other = serde_json::json!({"code": "ALARM_NOT_VALID", "descr": "assert rte: mem_access"});
    assert!(buggy_fixture_reason("incomplete", &[other], &["ALARM_NOT_VALID"]).is_some());

    // A buggy fixture that comes back clean is the loudest failure there is.
    assert!(buggy_fixture_reason("proved", &[], &[]).is_some());

    // And the fixed half is the one that notices a dead WP: with no prover it
    // reports WP_NOT_RUN, while the buggy half still passes its own criterion
    // off EVA. Measured with FRAMAC_PROVERS set to a prover that exists
    // nowhere.
    assert_eq!(
        buggy_fixture_reason(
            "incomplete",
            &[wp_dead.clone(), alarm],
            &["WP_NOT_RUN", "ALARM_NOT_VALID"]
        ),
        None
    );
    let reason = fixed_fixture_reason("incomplete", &[wp_dead], &["WP_NOT_RUN"])
        .expect("a fixed fixture that did not prove must not pass");
    assert!(reason.contains("WP_NOT_RUN"), "{reason}");

    // Proved but with something outstanding is not proved.
    assert!(fixed_fixture_reason(
        "proved",
        &[serde_json::json!({"code": "ASSUMED_VALID"})],
        &["ASSUMED_VALID"]
    )
    .is_some());
}

/// A comparison that did not happen must not read as one that found nothing.
///
/// The dangerous shape is the last case below and no integration test can stage
/// it: every variant proves, and no digest was ever established because the
/// ast-utils plug-in is absent or printSource outran its budget. Left alone,
/// the summary answers distinct_asts 0, duplicate_ast_count 0, verdict proved,
/// which is byte-identical to a matrix that really was checked and really was
/// clean. That is the miss this whole tool exists to catch, one level up.
#[test]
fn variant_summary_will_not_call_an_unchecked_matrix_proved() {
    let entry = |label: &str, verdict: &str, digest: serde_json::Value| {
        json!({"label": label, "verdict": verdict, "ast_digest": digest})
    };

    let clean = check_variants_summary(vec![
        entry("a", "proved", json!("d0")),
        entry("b", "proved", json!("d1")),
    ]);
    assert_eq!(clean["verdict"], "proved");
    assert_eq!(clean["distinct_asts"], 2);
    assert_eq!(clean["ast_digest_unavailable_count"], 0);
    assert!(clean["reason"].is_null());

    // A duplicate outranks the clean answer and names itself in the reason.
    let mut dup = entry("b", "proved", json!("d0"));
    dup["duplicate_ast"] = json!("a");
    let duplicated = check_variants_summary(vec![entry("a", "proved", json!("d0")), dup]);
    assert_eq!(duplicated["verdict"], "incomplete");
    assert_eq!(duplicated["duplicate_ast_count"], 1);
    assert_eq!(duplicated["distinct_asts"], 1);
    assert!(duplicated["reason"]
        .as_str()
        .unwrap()
        .contains("byte-identical"));

    // Every variant proved and nothing was comparable. The verdict must not be
    // "proved", and the reason must say which of the two gaps it is.
    let blind = check_variants_summary(vec![
        entry("a", "proved", serde_json::Value::Null),
        entry("b", "proved", serde_json::Value::Null),
    ]);
    assert_eq!(
        blind["verdict"], "incomplete",
        "no digest was established, so nothing was compared: {blind:?}"
    );
    assert_eq!(blind["ast_digest_unavailable_count"], 2);
    assert_eq!(blind["distinct_asts"], 0);
    assert!(blind["reason"]
        .as_str()
        .unwrap()
        .contains("compared to nothing"));

    // One missing digest is enough; the others being fine does not restore the
    // guarantee, because the missing one was compared to none of them.
    let partial = check_variants_summary(vec![
        entry("a", "proved", json!("d0")),
        entry("b", "proved", serde_json::Value::Null),
    ]);
    assert_eq!(partial["verdict"], "incomplete", "{partial:?}");
    assert_eq!(partial["ast_digest_unavailable_count"], 1);
    assert_eq!(partial["distinct_asts"], 1);
}

/// One printed AST under two machines is two programs.
#[test]
fn variant_summary_counts_a_machine_model_as_part_of_the_program() {
    let entry = |label: &str, machdep: &str, machdep_digest: serde_json::Value| {
        json!({
            "label": label,
            "verdict": "proved",
            "ast_digest": "d0",
            "machdep": machdep,
            "machdep_digest": machdep_digest,
        })
    };

    let summary = check_variants_summary(vec![
        entry("x86_64", "gcc_x86_64", serde_json::Value::Null),
        entry("riscv64", "rv64.yaml", json!("m0")),
    ]);
    assert_eq!(summary["distinct_asts"], 2, "{summary:?}");
    assert_eq!(summary["verdict"], "proved", "{summary:?}");

    // The file's content names the machine, not its path.
    let tmp = tempfile::tempdir().expect("tempdir");
    let first = tmp.path().join("a.yaml");
    let second = tmp.path().join("b.yaml");
    std::fs::write(&first, "sizeof_int: 4\n").expect("write");
    std::fs::write(&second, "sizeof_int: 4\n").expect("write");
    let digest = |path: &std::path::Path| machdep_digest(path.to_str());
    assert!(digest(&first).is_some());
    assert_eq!(digest(&first), digest(&second));

    std::fs::write(&second, "sizeof_int: 8\n").expect("edit");
    assert_ne!(digest(&first), digest(&second));

    // A builtin name opens no file and is compared by name.
    assert_eq!(machdep_digest(Some("gcc_x86_64")), None);
    assert_eq!(machdep_digest(None), None);
}

/// A crashed backend is read before the goal it left behind.
///
/// Extracted from check_payload as check_next_call, which is what made this
/// testable at all: the ordering used to be a 67-line fallback chain inside a
/// 296-line method, and breaking the first link failed nothing.
///
/// The order matters in both directions. A Why3 abort stamps goals FAILED with
/// no prover having answered, so pointing the caller at such a goal sends them
/// to rewrite an annotation that was never judged. But an abort that cost no
/// goal its verdict must not displace a call targeting a goal still open,
/// which is what anomaly_left_goals_unjudged gates.
#[test]
fn a_crashed_backend_outranks_the_goal_it_left_unjudged() {
    let diagnosis = json!({
        "next_action": {"tool": "run_wp", "args": {"model": "Typed+cast"}, "reason": "backend"}
    });
    let alarms = json!([{
        "marker": "#p1",
        "normalized_status": "unknown",
        "kind": "mem_access",
    }]);
    let goals = json!([{"stable_goal_id": "g1", "normalized_status": "unknown"}]);

    let next = |unjudged: bool| {
        check_next_call(NextCallInputs {
            backend_diagnosis: &diagnosis,
            anomaly_left_goals_unjudged: unjudged,
            eva_alarms: &alarms,
            wp: &serde_json::Value::Null,
            wp_goals: &goals,
            incomplete: &[],
            wanted: WantedAnalyses::BOTH,
            function: None,
        })
    };

    // The abort left something unjudged, so it is what the caller is sent at.
    assert_eq!(next(true)["reason"], "backend", "{:?}", next(true));

    // It cost no goal its verdict, so the open goal wins instead.
    assert_ne!(next(false)["reason"], "backend", "{:?}", next(false));
}

/// With nothing to point at, the fallback says which sentence it means.
///
/// "Nothing to target" and "nothing wrong" are different, and a clean run is
/// exactly when vacuity is worth raising: check runs no smoke tests unless
/// asked, so an over-strong requires proves everything and silently excludes
/// the branch it forbids.
#[test]
fn the_fallback_separates_a_clean_run_from_a_blocked_one() {
    let empty = json!([]);
    let next = |incomplete: &[serde_json::Value]| {
        check_next_call(NextCallInputs {
            backend_diagnosis: &json!({}),
            anomaly_left_goals_unjudged: false,
            eva_alarms: &empty,
            wp: &serde_json::Value::Null,
            wp_goals: &empty,
            incomplete,
            wanted: WantedAnalyses::BOTH,
            function: None,
        })
    };

    let clean = next(&[]);
    assert_eq!(clean["tool"], "get_wp_goals", "{clean:?}");
    assert!(clean["reason"].as_str().unwrap().contains("vacuity"), "{clean:?}");

    let blocked = next(&[json!({"code": incomplete_code::WP_NOT_RUN, "reason": "x"})]);
    assert!(!blocked["reason"].as_str().unwrap().contains("vacuity"), "{blocked:?}");

    // An analysis the caller left out is answered by asking for it, not by
    // reading the table nothing filled.
    let skipped = check_next_call(NextCallInputs {
        backend_diagnosis: &json!({}),
        anomaly_left_goals_unjudged: false,
        eva_alarms: &empty,
        wp: &serde_json::Value::Null,
        wp_goals: &empty,
        incomplete: &[],
        wanted: WantedAnalyses { eva: true, wp: false },
        function: None,
    });
    assert_eq!(skipped["tool"], "check", "{skipped:?}");
}

/// A proof that leaned on an impossible hypothesis is a gap, not a proof.
///
/// Frama-C spells this "valid_under_false_hypothesis" on the property while the
/// goal's own status stays "valid". It is neither of the two states
/// proved_goal_gap used to test for: property_is_dead matches only "_but_dead",
/// and goal_is_valid_under_hypotheses matches "valid_under_hyp". A goal in this
/// state answered both false and produced no gap, so check reported "proved"
/// over a proof that holds over no execution, while get_wp_goals reported it
/// through goal_needs_failure_classification. The two paths disagreed.
#[test]
fn a_vacuously_discharged_property_is_reported_rather_than_counted_as_proved() {
    let vacuous = json!([{
        "wpo": "w1",
        "stable_goal_id": "g1",
        "normalized_status": "valid",
        "normalized_property_status": "valid_under_false_hypothesis",
        "counts_as_progress": false,
        "vacuous": true,
        "vacuity_reason": "an earlier instance of the same property did not prove",
    }]);
    let mut items = Vec::new();
    wp_goal_gaps(&mut items, &json!([]), &vacuous);
    let codes: Vec<&str> = items.iter().filter_map(|i| i["code"].as_str()).collect();
    assert!(
        codes.contains(&"PROPERTY_VACUOUS"),
        "a vacuous proof produced no gap: {codes:?}"
    );

    // Not filed as dead code, which is a different finding with different
    // advice: dead code is unreachable, this statement is reachable.
    assert!(!codes.contains(&"PROPERTY_DEAD"), "{codes:?}");

    // And a genuinely valid goal still produces nothing, so the assertion above
    // is not just "every goal reports something".
    let mut clean = Vec::new();
    wp_goal_gaps(
        &mut clean,
        &json!([]),
        &json!([{
            "wpo": "w2",
            "stable_goal_id": "g2",
            "normalized_status": "valid",
            "normalized_property_status": "valid",
            "counts_as_progress": true,
        }]),
    );
    assert!(clean.is_empty(), "{clean:?}");
}

/// The probe payload for a run whose named functions each carry a hypothesis.
///
/// The probe is a separate frama-c run because the socket never carries these:
/// WP emits them from its batch entry point and the request that runs proofs
/// never reaches that code.
fn hypothesis_probe(functions: &[&str]) -> serde_json::Value {
    let text: String = functions
        .iter()
        .map(|function| {
            format!(
                "Memory model hypotheses for function '{function}':\n\
                 /*@ behavior wp_typed:\n\
                 \x20     requires \\separated(p, &g); */\n\
                 void {function}(int *p);\n"
            )
        })
        .collect();
    json!({
        "ran": true,
        "read_from": frama_c_mcp::mcp::server::checkgaps::PROBE_READ_FROM_SEPARATE_RUN,
        "model": "Typed+nocast",
        "hypotheses": frama_c_mcp::mcp::server::wpclass::wp_memory_model_hypotheses_in_text(&text),
    })
}

/// The case the whole item exists for: nothing is unproved, and the entry fires
/// anyway. A gate that only reported this alongside an unproved goal would skip
/// the run where the hypothesis does damage.
#[test]
fn a_memory_model_hypothesis_is_a_gap_even_when_every_goal_is_valid() {
    let gap = memory_model_hypothesis_gap(&hypothesis_probe(&["two"]))
        .expect("a hypothesis warning is a gap");
    assert_eq!(gap["code"], json!(incomplete_code::WP_MEMORY_MODEL_HYPOTHESIS));
    assert_eq!(gap["function_count"], json!(1));
    assert_eq!(gap["functions"][0]["function"], json!("two"));
    assert_eq!(
        gap["functions"][0]["hypotheses"],
        json!(["requires \\separated(p, &g);"])
    );
    assert_eq!(gap["functions_truncated"], json!(false));

    // Says where the answer came from, because it is not where a reader of the
    // rest of the payload would look.
    assert_eq!(
        gap["read_from"],
        json!("a separate frama-c run with provers off")
    );
}

/// A run WP printed no hypothesis for is not a run with an empty hypothesis
/// list; it carries no entry at all.
///
/// Both shapes of that: a probe whose output held no hypothesis block, and a
/// probe whose output held only WP's other warnings.
#[test]
fn a_run_with_no_hypothesis_carries_no_entry() {
    assert!(memory_model_hypothesis_gap(&hypothesis_probe(&[])).is_none());

    let noise = json!({
        "ran": true,
        "hypotheses": frama_c_mcp::mcp::server::wpclass::wp_memory_model_hypotheses_in_text(
            "[wp] Warning: Missing RTE guards\n[wp] Proved goals: 4 / 4\n"
        ),
    });
    assert!(memory_model_hypothesis_gap(&noise).is_none(), "{noise:?}");
}

/// One entry per run rather than one per function, with the untruncated count
/// beside a bounded sample. An entry per function would grow with the program
/// inside the payload that already has a size problem.
#[test]
fn the_function_sample_is_bounded_and_says_how_many_it_dropped() {
    let names: Vec<String> = (0..25).map(|n| format!("f{n:02}")).collect();
    let probe = hypothesis_probe(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let gap = memory_model_hypothesis_gap(&probe).expect("gap");
    assert_eq!(gap["function_count"], json!(25));
    assert_eq!(gap["functions"].as_array().expect("array").len(), 20);
    assert_eq!(gap["functions_truncated"], json!(true));
}

/// A probe that ran and found nothing is evidence of absence, and says so by
/// producing no entry rather than an entry with an empty list.
///
/// This is the pair to the test below: ran-and-empty and did-not-run both give
/// no entry here, and the two are told apart on the probe payload itself,
/// which carries a reason for the second and none for the first.
#[test]
fn a_probe_that_ran_and_found_nothing_produces_no_entry() {
    let clean = json!({"ran": true, "model": "Typed+nocast", "hypotheses": []});
    assert!(memory_model_hypothesis_gap(&clean).is_none());
}

/// The code carries guidance, because knowing a separation was assumed does not
/// tell a caller that the fix is a requires on the function rather than a
/// longer timeout.
#[test]
fn the_memory_model_hypothesis_code_carries_guidance() {
    let guidance = gap_guidance(incomplete_code::WP_MEMORY_MODEL_HYPOTHESIS);
    let text = guidance.as_str().expect("guidance is a string");
    assert!(text.contains("requires"), "{text}");
    assert!(!text.is_empty());
}

/// The guidance map is keyed by code, so an entry produced by this builder
/// resolves through the same lookup every other entry uses.
#[test]
fn the_memory_model_hypothesis_entry_resolves_its_guidance_by_code() {
    let gap = memory_model_hypothesis_gap(&hypothesis_probe(&["two"])).expect("gap");
    let guidance = incomplete_guidance(&[gap]);
    assert!(
        guidance
            .get(incomplete_code::WP_MEMORY_MODEL_HYPOTHESIS)
            .and_then(|entry| entry.as_str())
            .is_some_and(|text| text.contains("requires")),
        "{guidance:?}"
    );
}

/// A probe that did not run produces no entry, whatever the reason.
///
/// The two answers this payload exists to keep apart are "nothing was assumed"
/// and "nobody looked". A probe skipped because the caller wanted no WP, or
/// because WP failed, or because frama-c would not start, is the second, and
/// its reason travels on the payload rather than becoming a silent empty list.
#[test]
fn a_probe_that_did_not_run_produces_no_entry() {
    for reason in ["check did not run WP", "WP did not complete", "no project is loaded"] {
        let skipped = json!({"ran": false, "reason": reason, "hypotheses": []});
        assert!(memory_model_hypothesis_gap(&skipped).is_none(), "{reason}");
    }
    assert!(memory_model_hypothesis_gap(&hypothesis_probe(&["two"])).is_some());
}

/// The functions array is ordered by name, because it is hashed into the
/// receipt and WP's warning order is not a property of the program.
#[test]
fn the_reported_functions_are_ordered_by_name() {
    let probe = hypothesis_probe(&["zeta", "alpha", "mu"]);
    let gap = memory_model_hypothesis_gap(&probe).expect("gap");
    let names: Vec<&str> = gap["functions"]
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry["function"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(names, ["alpha", "mu", "zeta"]);
}

/// Two runs over the same warnings in different arrival orders digest the same,
/// which is what makes two receipts comparable.
#[test]
fn arrival_order_does_not_change_the_entry() {
    assert_eq!(
        memory_model_hypothesis_gap(&hypothesis_probe(&["alpha", "zeta"])),
        memory_model_hypothesis_gap(&hypothesis_probe(&["zeta", "alpha"]))
    );
}

/// An unresolved-call finding reaches the verdict as its own code.
///
/// The dispatch in proofread_finding_gaps ends with a negative guard, so a
/// category added anywhere below it is dropped with no warning at all. This
/// pins that the arm sits above that guard.
#[test]
fn an_unresolved_call_finding_becomes_an_incomplete_entry() {
    let wp = json!({
        "ok": true,
        "proofread_report": {
            "findings": [{
                "id": "unresolved-call:run:5",
                "severity": "high",
                "category": "unresolved_call",
                "function": "run",
                "callee_expression": "*f",
                "stmt_id": 5,
                "source_location": {"file": "indirect-call.c", "line": 28},
                "message": "run calls through *f, which names no callee.",
            }]
        }
    });
    let items = check_incomplete_items(
        Some(true),
        &json!({"ok": true}),
        &json!({"ok": true}),
        &json!([]),
        &wp,
        &json!({"entries": []}),
        WantedAnalyses::BOTH,
    );
    let entry = items
        .iter()
        .find(|item| item["code"] == json!(incomplete_code::INDIRECT_CALL_UNRESOLVED))
        .unwrap_or_else(|| panic!("no indirect-call entry: {items:?}"));
    assert_eq!(entry["function"], json!("run"));
    assert_eq!(entry["callee_expression"], json!("*f"));
    assert_eq!(entry["stmt_id"], json!(5));
    assert_eq!(entry["source_location"]["line"], json!(28));

    // Says plainly what it read, so a caller who has already written the clause
    // is not left thinking the annotation did not take.
    assert!(
        entry["reports"].as_str().is_some_and(|text| text.contains("call shape")),
        "{entry:?}"
    );
}

/// The guidance names both halves of the fix and rules out the one a prover
/// timeout would suggest.
#[test]
fn the_indirect_call_guidance_rules_out_a_longer_timeout() {
    let text = gap_guidance(incomplete_code::INDIRECT_CALL_UNRESOLVED);
    let text = text.as_str().expect("guidance is a string");
    assert!(text.contains("calls"), "{text}");
    assert!(text.contains("timeout"), "{text}");
}

/// A probe that could not run makes the run loud rather than clean.
///
/// This is the half that matters more. WP proving every goal while the probe
/// failed is a proof whose assumptions are unknown, and an empty hypothesis
/// list would report it as a proof that assumed nothing.
#[test]
fn a_failed_probe_is_reported_as_an_unread_assumption() {
    let failed = json!({
        "ran": false,
        "reason": "frama-c exited 1 during the memory-model probe",
        "exit_code": 1,
        "hypotheses": [],
    });
    let gap = memory_model_unchecked_gap(&failed, WantedAnalyses::BOTH).expect("gap");
    assert_eq!(gap["code"], json!(incomplete_code::WP_MEMORY_MODEL_UNCHECKED));
    assert_eq!(gap["exit_code"], json!(1));
    assert!(
        gap["reason"].as_str().is_some_and(|text| text.contains("could not read")),
        "{gap:?}"
    );
}

/// A probe that ran carries no unread-assumption gap, whether or not it found
/// anything: that case is answered by the entry above it.
#[test]
fn a_probe_that_ran_is_not_an_unread_assumption() {
    let ran = json!({"ran": true, "hypotheses": []});
    assert!(memory_model_unchecked_gap(&ran, WantedAnalyses::BOTH).is_none());
}

/// A check that wanted no WP has no proof for an assumption to own, so it
/// carries neither half.
#[test]
fn an_eva_only_check_carries_no_memory_model_gap() {
    let skipped = probe_absent("check did not run WP", true);
    let eva_only = WantedAnalyses { eva: true, wp: false };
    assert!(memory_model_unchecked_gap(&skipped, eva_only).is_none());
    assert!(memory_model_unchecked_gap(&skipped, WantedAnalyses::BOTH).is_none());
}

/// A run where WP itself failed already says so, and saying it twice would
/// report one absence as two gaps.
#[test]
fn a_run_where_wp_failed_does_not_also_report_an_unread_assumption() {
    let skipped = probe_absent("WP did not complete", true);
    assert!(memory_model_unchecked_gap(&skipped, WantedAnalyses::BOTH).is_none());
}

/// check reads the run's own probe rather than paying for a second one.
///
/// run_wp probes inside the WP lock, over the AST it proved. Running a second
/// probe in check would cost another frama-c process per call, measured at 2.3
/// seconds, would put the same answer under two keys, and would run outside
/// that lock, so it could describe a project loaded after the proofs.
///
/// Through the reader rather than around it. This asserted on
/// memory_model_hypothesis_gap with a hand-built pointer, which is the gap
/// formatter and not the read-through: it passed with every line of the
/// read-through reverted. The frama-c path is a name no process is spawned
/// under, because a payload carrying a probe never reaches one.
#[tokio::test]
async fn a_check_reads_the_probe_its_wp_run_already_made() {
    let server = lazy_server(MISSING_FRAMA_C);
    let wp = json!({
        "ok": true,
        "memory_model_probe": {
            "ran": true,
            "model": "Typed+nocast",
            "hypotheses": [{"function": "two", "hypotheses": ["requires \\separated(p, &g);"]}],
        },
    });

    let probe = server.memory_model_probe(WantedAnalyses::BOTH, &wp).await;
    assert_eq!(probe, wp["memory_model_probe"], "{probe:?}");

    let gap = memory_model_hypothesis_gap(&probe).expect("gap");
    assert_eq!(gap["functions"][0]["function"], json!("two"), "{gap:?}");
}

/// A WP payload from a build that did not probe is not a probe that found
/// nothing.
///
/// The reader turns a missing key into a stated ran:false, which
/// memory_model_unchecked_gap then reports. Asserting instead that a bare null
/// yields no gap tested the formatter's tolerance of a null and described the
/// opposite of what check does with a payload that carries no probe.
#[tokio::test]
async fn a_wp_payload_without_a_probe_key_is_not_a_clean_probe() {
    let server = lazy_server(MISSING_FRAMA_C);

    let probe = server
        .memory_model_probe(WantedAnalyses::BOTH, &json!({"ok": true}))
        .await;
    assert_eq!(probe["ran"], json!(false), "{probe:?}");
    assert_eq!(
        probe["reason"],
        json!("the WP run reported no memory-model probe"),
        "{probe:?}"
    );

    // No hypothesis entry, because none was read, and an unchecked entry
    // instead, because a run whose assumptions nobody read is a gap.
    assert!(memory_model_hypothesis_gap(&probe).is_none(), "{probe:?}");
    assert!(
        memory_model_unchecked_gap(&probe, WantedAnalyses::BOTH).is_some(),
        "{probe:?}"
    );
}

/// The parser's sentinel for a warning it could not read is not a hypothesis.
///
/// WP keys the record as a memory-model hypothesis and the parser keeps it,
/// because a warning it cannot read is still evidence WP said something. It
/// names no function and carries no clause, so counting it as a separation
/// would claim one nobody read, under a reason telling the caller to write a
/// requires it has no text for.
#[test]
fn an_unparsed_warning_is_not_reported_as_an_assumed_separation() {
    let probe = json!({
        "ran": true,
        "read_from": "a separate frama-c run with provers off",
        "hypotheses": [{
            "function": null,
            "hypotheses": [],
            "hypothesis_count": 0,
            "hypotheses_truncated": false,
            "unparsed_warning_count": 2,
            "source_location": null,
            "matched_by": "log_category",
        }],
    });
    assert!(memory_model_hypothesis_gap(&probe).is_none(), "{probe:?}");

    // And it is not silence either: unread is its own answer.
    let unchecked = memory_model_unchecked_gap(&probe, WantedAnalyses::BOTH)
        .unwrap_or_else(|| panic!("an unread warning vanished: {probe:?}"));
    assert_eq!(
        unchecked["code"],
        json!(incomplete_code::WP_MEMORY_MODEL_UNCHECKED)
    );
    assert_eq!(unchecked["unparsed_warning_count"], json!(2));
}

/// A run with both reports the clauses it read and says how many it did not.
///
/// The sample would otherwise look complete, since the count beside it counts
/// only what parsed.
#[test]
fn an_unread_warning_travels_beside_the_clauses_that_were_read() {
    let probe = json!({
        "ran": true,
        "read_from": "a separate frama-c run with provers off",
        "hypotheses": [
            {
                "function": "two",
                "hypotheses": ["requires \\separated(p, &g);"],
                "hypothesis_count": 1,
                "hypotheses_truncated": false,
                "source_location": null,
                "matched_by": "message_text",
            },
            {
                "function": null,
                "hypotheses": [],
                "hypothesis_count": 0,
                "hypotheses_truncated": false,
                "unparsed_warning_count": 3,
                "source_location": null,
                "matched_by": "log_category",
            },
        ],
    });
    let gap = memory_model_hypothesis_gap(&probe).expect("a parsed clause is still a gap");

    // One function, not two: the sentinel is not one of them.
    assert_eq!(gap["function_count"], json!(1), "{gap:?}");
    assert_eq!(gap["functions"].as_array().map(Vec::len), Some(1), "{gap:?}");
    assert_eq!(gap["functions"][0]["function"], json!("two"), "{gap:?}");
    assert_eq!(gap["unparsed_warning_count"], json!(3), "{gap:?}");

    // The unread half is already reported here, so it is not a second entry.
    assert!(
        memory_model_unchecked_gap(&probe, WantedAnalyses::BOTH).is_none(),
        "{probe:?}"
    );
}

/// The WP message gates: which texts they take, and that repeats collapse.
#[test]
fn wp_message_gaps_classify_and_collapse_repeats() {
    let message = |plugin: &str, kind: &str, text: &str, line: u64| {
        json!({"plugin": plugin, "kind": kind, "message": text, "source": {"base": "f.c", "line": line}})
    };
    let messages = [
        message("wp", "ERROR", "Non-natural loop detected in function 'f'.\nThis case is not supported yet (skipped verification).", 3),
        message("wp", "WARNING", "Statement specifications not yet supported (skipped).", 4),
        message("wp", "WARNING", "Accessing union fields with Typed model might be unsound.\nPlease refer to WP manual.", 5),
        message("wp", "WARNING", "Accessing union fields with Typed model might be unsound.\nPlease refer to WP manual.", 6),
        json!({"plugin": "wp", "kind": "WARNING", "message": "No definition for 'val' interpreted as reads nothing"}),
        {
            let mut generated = message("kernel", "WARNING", "Neither code nor specification for function ext, generating default exits, assigns and terminates. See -generated-spec-* options for more info.", 7);
            generated["category"] = json!("annot:missing-spec");
            generated
        },

        // The same sentence from anywhere but the kernel's missing-spec
        // category is not the invented contract.
        message("kernel", "WARNING", "Neither code nor specification for function other, generating default exits, assigns and terminates.", 10),
        // Present in every run with a contracted extern, and not a finding.
        message("kernel", "WARNING", "Neither code nor explicit exits and terminates for function g, generating default clauses. See -generated-spec-* options for more info.", 8),
        message("wp", "WARNING", "No 'assigns' specification for function 'main'.", 9),
    ];
    let gaps = wp_message_gaps(&messages, Some("Typed+nocast"));
    let codes: Vec<&str> = gaps.iter().filter_map(|gap| gap["code"].as_str()).collect();
    assert_eq!(
        codes,
        [
            "WP_VERIFICATION_SKIPPED",
            "WP_ANNOTATION_SKIPPED",
            "WP_UNSOUND_ENCODING",
            "WP_UNSOUND_ENCODING",
            "GENERATED_CALLEE_SPEC",
        ],
        "{gaps:?}"
    );
    // The two union warnings are one finding printed at two places.
    assert_eq!(gaps[2]["locations"].as_array().map(Vec::len), Some(2), "{gaps:?}");
    // A message with no source still yields its entry.
    assert_eq!(gaps[3]["locations"], json!([]), "{gaps:?}");

    assert!(wp_message_gaps(&[], Some("Typed+nocast")).is_empty());
    let cast = wp_message_gaps(&[], Some("Typed+cast"));
    assert_eq!(cast.len(), 1);
    assert_eq!(cast[0]["code"], "WP_WEAKENED_MODEL");
    assert_eq!(cast[0]["selectors"], json!(["+cast"]));

    // Every selector that leaves C semantics is named, and their sound
    // counterparts are not.
    assert_eq!(weakening_model_selectors(Some("Typed+nat+real")), ["+nat", "+real"]);
    assert_eq!(weakening_model_selectors(Some("Typed+CAST+nat")), ["+cast", "+nat"]);
    assert!(weakening_model_selectors(Some("Typed+nocast+int+float")).is_empty());
    assert!(weakening_model_selectors(None).is_empty());
}

/// The bit-field and allocation messages, verbatim as WP printed them.
///
/// The bit-field text is 34.0 beta's, from tests/fixtures/wp-bitfield.c; 32.1
/// and 33.0 print nothing for it, so the first case is a 34-only finding. The
/// allocation texts are 33.0's (and 34's, which repeats them) and the two
/// clause wordings are 34.0 beta's, from wp-alloc-model.c and wp-alloc-custom.c.
#[test]
fn wp_message_gaps_take_the_measured_bitfield_and_allocation_texts() {
    let message = |text: &str| {
        json!({"plugin": "wp", "kind": "WARNING", "message": text,
               "source": {"base": "f.c", "line": 1}})
    };
    let bitfield = wp_message_gaps(
        &[message("Accessing bitfields with Typed model might be unsound.\nPlease refer to WP manual.")],
        Some("Typed"),
    );
    assert_eq!(bitfield.len(), 1, "{bitfield:?}");
    assert_eq!(bitfield[0]["code"], "WP_UNSOUND_ENCODING");

    for text in [
        "Allocation, initialization and danglingness not yet implemented\n(\\freeable(p))",
        "Unsupported allocates/frees clause",
        "Unsupported frees/allocates clause (skipped)",
    ] {
        let gaps = wp_message_gaps(&[message(text)], Some("Typed"));
        assert_eq!(gaps.len(), 1, "{text}: {gaps:?}");
        assert_eq!(gaps[0]["code"], "WP_ALLOCATION_UNMODELED", "{text}");
    }

    // Different features that share a phrase, and the same text from another
    // plugin, are not this finding.
    for (plugin, text) in [
        ("wp", "\\aligned not yet implemented"),
        ("wp", "Unsupported feature elsewhere"),
        ("kernel", "Unsupported allocates/frees clause"),
    ] {
        let other = json!({"plugin": plugin, "kind": "WARNING", "message": text});
        assert!(wp_message_gaps(&[other], Some("Typed")).is_empty(), "{plugin}: {text}");
    }
    assert!(!gap_guidance(incomplete_code::WP_ALLOCATION_UNMODELED).is_null());
}

/// Recorded `frama-c -wp -wp-model Typed` output of each diagnostic fixture on
/// each version measured here, replayed through the CLI message reader and the
/// classifier. These are the logs the fixtures' header comments describe.
///
/// Exercise the batch evidence from Frama-C 32.1, 33.0 and 34.0 beta.
/// The live MCP fixture exercises the supported 33.0 socket path.
#[test]
fn recorded_cli_logs_classify_per_frama_c_version() {
    let codes = |log: &str| -> Vec<(String, String)> {
        let messages = frama_c_mcp::mcp::server::wpcli::parse_cli_messages(log);
        wp_message_gaps(&messages, Some("Typed"))
            .iter()
            .map(|gap| {
                (
                    gap["code"].as_str().unwrap_or_default().to_string(),
                    gap["reason"].as_str().unwrap_or_default().to_string(),
                )
            })
            .collect()
    };
    let only = |found: &[(String, String)], code: &str| {
        found.iter().filter(|(c, _)| c == code).count()
    };

    // The clean control reports nothing on all three versions.
    for log in [
        include_str!("../fixtures/wp-diagnostics/clean-control.32.1.txt"),
        include_str!("../fixtures/wp-diagnostics/clean-control.33.0.txt"),
        include_str!("../fixtures/wp-diagnostics/clean-control.34.0-beta.txt"),
    ] {
        assert!(codes(log).is_empty(), "{:?}", codes(log));
    }

    // Bit-field: silent on 33.0, the 34.0 beta warning classifies.
    assert!(codes(include_str!("../fixtures/wp-diagnostics/bitfield.32.1.txt")).is_empty());
    assert!(codes(include_str!("../fixtures/wp-diagnostics/bitfield.33.0.txt")).is_empty());
    let bitfield = codes(include_str!("../fixtures/wp-diagnostics/bitfield.34.0-beta.txt"));
    assert_eq!(bitfield.len(), 1, "{bitfield:?}");
    assert_eq!(bitfield[0].0, "WP_UNSOUND_ENCODING");
    assert!(bitfield[0].1.contains("bitfields"), "{bitfield:?}");

    // Allocation predicates: both versions print the not-yet-implemented
    // text, and only 34.0 beta adds clause texts.
    let model32 = codes(include_str!("../fixtures/wp-diagnostics/alloc-model.32.1.txt"));
    assert!(!model32.is_empty(), "{model32:?}");
    assert_eq!(model32.len(), only(&model32, "WP_ALLOCATION_UNMODELED"), "{model32:?}");
    let model33 = codes(include_str!("../fixtures/wp-diagnostics/alloc-model.33.0.txt"));
    assert_eq!(model33.len(), only(&model33, "WP_ALLOCATION_UNMODELED"), "{model33:?}");
    assert!(!model33.is_empty(), "{model33:?}");
    assert!(model33.iter().all(|(_, reason)| !reason.contains("clause")), "{model33:?}");
    let model34 = codes(include_str!("../fixtures/wp-diagnostics/alloc-model.34.0-beta.txt"));
    assert_eq!(model34.len(), only(&model34, "WP_ALLOCATION_UNMODELED"), "{model34:?}");
    assert!(model34.iter().any(|(_, reason)| reason.contains("clause")), "{model34:?}");

    // Explicit custom clauses: silent on 33.0, so the messages alone find
    // nothing there (allocation_clause_gaps covers that from the property
    // table); named by 34.0 beta.
    assert!(codes(include_str!("../fixtures/wp-diagnostics/alloc-custom.32.1.txt")).is_empty());
    assert!(codes(include_str!("../fixtures/wp-diagnostics/alloc-custom.33.0.txt")).is_empty());
    let custom34 = codes(include_str!("../fixtures/wp-diagnostics/alloc-custom.34.0-beta.txt"));
    assert_eq!(custom34.len(), 1, "{custom34:?}");
    assert_eq!(custom34[0].0, "WP_ALLOCATION_UNMODELED");
    assert!(custom34[0].1.contains("clause"), "{custom34:?}");
}

/// The structural entry for an allocates/frees clause WP printed nothing for.
///
/// Rows are as Frama-C 33.0's kernel.properties.fetchStatus returned them for
/// wp-alloc-custom.c: a frees clause shares kind "allocates", the libc carries
/// its own, and a defined function without a clause has none.
#[test]
fn allocation_clause_gaps_read_the_property_table_and_stay_scoped() {
    let row = |descr: &str, kind: &str, scope: &str, libc: bool| {
        json!({"kind": kind, "descr": descr, "scope": scope, "status": "considered_valid",
               "from_libc": libc, "source": {"base": "wp-alloc-custom.c", "line": 9}})
    };
    let table = [
        row("allocates \\result;", "allocates", "#F24", false),
        row("frees p;", "allocates", "#F30", false),
        row("assigns \\nothing;", "assigns", "#F33", false),
        row("allocates \\result;", "allocates", "#F99", true),
        row("allocates \\nothing;", "allocates", "#F66", false),
    ];

    let all = allocation_clause_gaps(&table, None);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0]["code"], "WP_ALLOCATION_UNMODELED");
    assert_eq!(all[0]["evidence"], "property_table");
    // The libc row and the assigns row are not counted.
    assert_eq!(all[0]["clause_count"], json!(3), "{all:?}");

    let scoped = allocation_clause_gaps(&table, Some(&["#F30"]));
    assert_eq!(scoped[0]["clause_count"], json!(1), "{scoped:?}");
    assert!(allocation_clause_gaps(&table, Some(&["#F33"])).is_empty());

    let caller = allocation_clause_gaps(&table, Some(&["#F24", "#F30", "#F33"]));
    assert_eq!(caller[0]["clause_count"], json!(2), "{caller:?}");
}

/// WP's smoke-test output as the probe reads it, and the gaps built from it.
///
/// The text is Frama-C 33.0's, measured on a function whose requires is
/// contradictory: the doomed goal is printed twice and counted in the summary.
#[test]
fn smoke_probe_output_becomes_smoke_gaps() {
    let failed_run = "[wp] 6 goals scheduled\n\
        [wp] [Failed] (Doomed) typed_nocast_f_wp_smoke_default_requires (Qed)\n\
        [wp] vac.c:4: Warning: Failed smoke-test\n\
        [wp] [Failed] (Doomed) typed_nocast_f_wp_smoke_default_requires (Qed)\n\
        [wp] Proved goals:    9 / 10\n\
          Smoke Tests:       1 / 2\n";
    let parsed = parse_smoke_output(failed_run);
    assert_eq!(parsed["failed"], json!(["typed_nocast_f_wp_smoke_default_requires"]));
    assert_eq!((parsed["passed"].as_u64(), parsed["total"].as_u64()), (Some(1), Some(2)));

    let mut probe = parsed.clone();
    probe["ran"] = json!(true);
    let gaps = smoke_test_gaps(true, &json!({"smoke_probe": probe}));
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0]["code"], incomplete_code::SMOKE_TEST_FAILED);

    // The count comes from the summary, not from the goal lines: WP prints one
    // "[Failed] (Doomed)" line per doomed goal but repeats it, and the summary
    // is what says how many of the smoke goals it proved.
    assert!(
        gaps[0]["reason"].as_str().is_some_and(|reason| reason.contains("1 smoke goal")),
        "{gaps:?}"
    );
    let two_failed = json!({"smoke_probe": {"ran": true, "passed": 0, "total": 2, "failed": ["a"]}});
    assert!(
        smoke_test_gaps(true, &two_failed)[0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("2 smoke goal")),
        "the summary count must win over the goal lines"
    );

    // Not asked for: nothing, whatever the payload holds.
    assert!(smoke_test_gaps(false, &json!({"smoke_probe": probe})).is_empty());

    // A clean probe, and a run that generated no smoke goal at all.
    let clean = json!({"smoke_probe": {"ran": true, "passed": 1, "total": 1, "failed": []}});
    assert!(smoke_test_gaps(true, &clean).is_empty());
    let none = parse_smoke_output("[wp] Proved goals:    3 / 3\n");
    assert!(none["passed"].is_null() && none["total"].is_null(), "{none:?}");

    // The summary alone still counts, so a reworded goal line cannot hide one.
    let summary_only = json!({"smoke_probe": {"ran": true, "passed": 0, "total": 1, "failed": []}});
    assert_eq!(smoke_test_gaps(true, &summary_only)[0]["code"], incomplete_code::SMOKE_TEST_FAILED);

    // Asked for and not run: unchecked, carrying the probe's own reason.
    let unchecked = smoke_test_gaps(true, &json!({"smoke_probe": {"ran": false, "reason": "timed out"}}));
    assert_eq!(unchecked[0]["code"], incomplete_code::SMOKE_TEST_UNCHECKED);
    assert_eq!(unchecked[0]["reason"], "timed out");
    assert_eq!(smoke_test_gaps(true, &json!({}))[0]["code"], incomplete_code::SMOKE_TEST_UNCHECKED);
}

/// The prop selection rules: names, categories, exclusions.
#[test]
fn prop_filters_select_rows_by_name_kind_and_exclusion() {
    let rows = [
        json!({"key": "#p1", "kind": "assert", "names": ["one"]}),
        json!({"key": "#p2", "kind": "assert", "names": ["two"]}),
        json!({"key": "#p3", "kind": "ensures", "names": ["pos"]}),
        json!({"key": "#p4", "kind": "loop_invariant", "names": []}),
        json!({"key": "#p5", "kind": "assigns", "names": []}),
    ];
    let rows: Vec<&serde_json::Value> = rows.iter().collect();
    let select = |prop: &str| frama_c_mcp::mcp::server::analysis::select_prop_rows(&rows, prop);

    assert_eq!(select("two"), ["#p2"]);
    assert_eq!(select("+two, pos"), ["#p2", "#p3"]);
    assert_eq!(select("-one"), ["#p2", "#p3", "#p4", "#p5"]);
    assert_eq!(select("@assert"), ["#p1", "#p2"]);
    assert_eq!(select("@assert,-one"), ["#p2"]);
    assert_eq!(select("@invariant"), ["#p4"]);
    assert!(select("nope").is_empty());
}

/// The two gates that fail closed on evidence that was not read.
///
/// WP_MESSAGES_TRUNCATED: four codes are derived from the message stream and
/// from nothing else, so an unread stream and a clean one both produce an empty
/// list and the verdict came back proved.
///
/// WP_GOALS_CHANGED_UNDER_CHECK: run_wp drops main_wp_lock when it returns and
/// check reads the goals afterwards, so a concurrent reload can clear the table
/// in that window; the run's own goal count is what notices. It is skipped
/// under prop, where retain_selected_goals trims the run's goals while the read
/// back is the whole session table and the two legitimately differ (measured on
/// prop-named-asserts.c: 4 against 7), and where the verdict can never be
/// proved anyway.
///
/// "ok": false keeps the memory-model probe from spawning a process, so this
/// stays a unit test.
#[tokio::test]
async fn evidence_that_was_not_read_fails_closed() {
    use frama_c_mcp::mcp::server::analysis::RunEvidenceInputs;
    use frama_c_mcp::mcp::server::checkgaps::WantedAnalyses;

    let server = lazy_server("frama-c");
    let wp = json!({"ok": false, "measurement": {"goals": 7}});
    let codes = |gates: &frama_c_mcp::mcp::server::analysis::RunEvidenceGates| -> Vec<String> {
        gates
            .gaps
            .iter()
            .filter_map(|gap| gap["code"].as_str().map(str::to_string))
            .collect()
    };
    let inputs = |truncated: bool, prop: Option<&'static str>, goals: &'static serde_json::Value| {
        RunEvidenceInputs {
            wanted: WantedAnalyses { eva: false, wp: true },
            requested_smoke: false,
            rte: false,
            narrowed_by_prop: prop,
            messages: &[],
            messages_truncated: truncated,
            wp: &wp,
            wp_goals: goals,
        }
    };

    static EMPTY: std::sync::LazyLock<serde_json::Value> =
        std::sync::LazyLock::new(|| json!([]));
    static SEVEN: std::sync::LazyLock<serde_json::Value> = std::sync::LazyLock::new(|| {
        json!((0..7).map(|i| json!({"stable_goal_id": format!("g{i}")})).collect::<Vec<_>>())
    });

    // The run produced 7 and none were read back: the table moved.
    let moved = codes(&server.run_evidence_gates(inputs(false, None, &EMPTY)).await);
    assert!(moved.contains(&"WP_GOALS_CHANGED_UNDER_CHECK".to_string()), "{moved:?}");

    // The same counts agree, so nothing is claimed.
    let agreed = codes(&server.run_evidence_gates(inputs(false, None, &SEVEN)).await);
    assert!(!agreed.contains(&"WP_GOALS_CHANGED_UNDER_CHECK".to_string()), "{agreed:?}");

    // Under prop the two legitimately differ and the gate must stay quiet.
    let narrowed = codes(&server.run_evidence_gates(inputs(false, Some("two"), &EMPTY)).await);
    assert!(!narrowed.contains(&"WP_GOALS_CHANGED_UNDER_CHECK".to_string()), "{narrowed:?}");

    // A short drain is reported whatever the goals say.
    let truncated = codes(&server.run_evidence_gates(inputs(true, None, &SEVEN)).await);
    assert!(truncated.contains(&"WP_MESSAGES_TRUNCATED".to_string()), "{truncated:?}");

    let complete = codes(&server.run_evidence_gates(inputs(false, None, &SEVEN)).await);
    assert!(!complete.contains(&"WP_MESSAGES_TRUNCATED".to_string()), "{complete:?}");
}

/// Only the program's own entry starts from the initializers. A scoped run
/// from anything else used to, and "f() { a[g] = 1; }" behind "set(42)" in
/// main came back with no alarm at all.
#[test]
fn eva_starts_a_scoped_entry_from_an_unknown_global_state() {
    use frama_c_mcp::mcp::server::analysis::eva_lib_entry;
    assert!(!eva_lib_entry("main"));
    assert!(eva_lib_entry("f"));
}

/// SV-COMP states the property as an unreachable call, which WP never sees
/// unless a precondition makes the call an obligation. Name-based on purpose,
/// so only harness functions are ever reported.
#[test]
fn an_unencoded_svcomp_property_is_a_gap() {
    use frama_c_mcp::mcp::server::checkgaps::reachability_property_gap;
    // An encoded assert does not cover the error function it calls.
    assert!(reachability_property_gap(&[
        ("reach_error".to_string(), false),
        ("__VERIFIER_assert".to_string(), true),
    ])
    .is_some());
    let gap = reachability_property_gap(&[
        ("reach_error".to_string(), false),
        ("__VERIFIER_assert".to_string(), false),
        ("main".to_string(), false),
    ])
    .expect("no harness function encoded");
    assert_eq!(gap["code"], incomplete_code::REACHABILITY_PROPERTY_UNENCODED);
    let names: Vec<&str> = gap["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["function"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["reach_error", "__VERIFIER_assert"], "{gap}");
    assert!(!gap_guidance(incomplete_code::REACHABILITY_PROPERTY_UNENCODED).is_null());

    // Encoded, or not a harness at all: nothing to say.
    assert!(reachability_property_gap(&[("reach_error".to_string(), true)]).is_none());
    assert!(reachability_property_gap(&[("main".to_string(), false)]).is_none());
}

/// Recursive logic definitions are listed, never gated, and "nobody asked"
/// never looks like "none found".
#[test]
fn assumed_definitions_separates_none_found_from_not_asked() {
    use frama_c_mcp::mcp::server::checkgaps::assumed_definitions;
    let found = json!({"definitions": [{"name": "bad", "kind": "function", "file": "a.c", "line": 1, "cycle": ["bad"]}]});
    let payload = assumed_definitions(Ok(&found));
    assert_eq!(payload["ran"], true);
    assert_eq!(payload["recursive_logic"][0]["name"], "bad");
    assert!(payload["reason"].as_str().is_some(), "{payload}");

    let none = assumed_definitions(Ok(&json!({"definitions": []})));
    assert_eq!(none["ran"], true);
    assert!(none["reason"].is_null(), "{none}");

    let failed = assumed_definitions(Err("plug-in too old".to_string()));
    assert_eq!(failed["ran"], false);
    assert_eq!(failed["reason"], "plug-in too old");
    let malformed = assumed_definitions(Ok(&json!({"error": "x"})));
    assert_eq!(malformed["ran"], false, "{malformed}");
}

/// A threaded program is analyzed sequentially; the gap says so and the next
/// call goes to the one tool that looks at interleavings.
#[test]
fn a_program_that_creates_threads_is_a_gap() {
    use frama_c_mcp::mcp::server::checkgaps::concurrent_program_gap;
    assert!(concurrent_program_gap(&[]).is_none());
    let gap = concurrent_program_gap(&["pthread_create"]).expect("gap");
    assert_eq!(gap["code"], incomplete_code::CONCURRENT_PROGRAM);
    assert!(!gap_guidance(incomplete_code::CONCURRENT_PROGRAM).is_null());

    let incomplete = vec![gap];
    let next = check_next_call(NextCallInputs {
        backend_diagnosis: &json!({}),
        anomaly_left_goals_unjudged: false,
        eva_alarms: &json!([]),
        wp: &serde_json::Value::Null,
        wp_goals: &json!([]),
        incomplete: &incomplete,
        wanted: WantedAnalyses::BOTH,
        function: None,
    });
    assert_eq!(next["tool"], "analyze_concurrency", "{next}");

    // With EVA left out, the next call is the check that runs it.
    let next = check_next_call(NextCallInputs {
        backend_diagnosis: &json!({}),
        anomaly_left_goals_unjudged: false,
        eva_alarms: &json!([]),
        wp: &serde_json::Value::Null,
        wp_goals: &json!([]),
        incomplete: &incomplete,
        wanted: WantedAnalyses { eva: false, wp: true },
        function: None,
    });
    assert_eq!(next["tool"], "check", "{next}");
}

/// Frama-C keeps only include and define flags from a compilation database.
/// The ones that change meaning are counted per entry and become a gap; -std
/// and optimisation flags are not among them.
#[test]
fn dropped_semantic_compile_flags_are_a_gap() {
    use frama_c_mcp::mcp::server::checkgaps::compile_flags_dropped_gap;
    use frama_c_mcp::mcp::server::project::compile_database_dropped_flags;
    let entries = json!([
        {"file": "a.c", "arguments": ["cc", "-std=gnu11", "-O2", "-funsigned-char", "-funsigned-char", "-c", "a.c"]},
        {"file": "b.c", "command": "cc -m32 -fwrapv -Iinc -DX=1 -c b.c"},
        {"file": "c.c", "command": "clang --target=riscv64 -mabi=lp64 -c c.c"},
        {"file": "d.c", "command": "cc -funsigned-char-not-a-flag -c d.c"},
    ]);
    let dropped = compile_database_dropped_flags(entries.as_array().unwrap());
    let names: Vec<&String> = dropped.as_object().unwrap().keys().collect();
    assert_eq!(names, ["--target", "-funsigned-char", "-fwrapv", "-m32", "-mabi"], "{dropped}");
    assert_eq!(dropped["-funsigned-char"]["entries"], 1, "counted once per entry");

    let gap = compile_flags_dropped_gap(&json!({"compilation_database_dropped_flags": dropped}))
        .expect("gap");
    assert_eq!(gap["code"], incomplete_code::COMPILE_FLAGS_DROPPED);
    assert!(!gap_guidance(incomplete_code::COMPILE_FLAGS_DROPPED).is_null());

    assert!(compile_flags_dropped_gap(&json!({"compilation_database_dropped_flags": {}})).is_none());
    assert!(compile_flags_dropped_gap(&json!({"compilation_database_dropped_flags": null})).is_none());
    assert!(compile_flags_dropped_gap(&json!({})).is_none());
    assert!(compile_flags_dropped_gap(&json!({"compilation_database_dropped_flags": {"unreadable": "x"}})).is_none());
    let unreadable = frama_c_mcp::mcp::server::project::CompileDatabase::read("/nonexistent/compile_commands.json");
    assert!(unreadable.dropped_flags()["unreadable"].as_str().is_some(), "{}", unreadable.dropped_flags());
}

/// The kind of a doomed smoke goal comes from WP's JSON report, whose shape
/// was measured on 33.0, and the gap counts each half separately.
#[test]
fn smoke_failures_are_split_into_vacuous_contracts_and_dead_code() {
    use frama_c_mcp::mcp::server::wpcli::{parse_smoke_report, smoke_failure_kind};
    assert_eq!(smoke_failure_kind("vac_wp_smoke_default_requires"), "contract_vacuous");
    assert_eq!(smoke_failure_kind("dead_wp_smoke_dead_code_s5"), "unreachable_code");
    assert_eq!(smoke_failure_kind("f_wp_smoke_dead_loop_s3"), "unreachable_code");
    assert_eq!(smoke_failure_kind("f_wp_smoke_something_new"), "unclassified");
    assert_eq!(smoke_failure_kind("f_ensures"), "unclassified");

    let report = json!([
        {"goal": "typed_dead_wp_smoke_default_requires", "property": "dead_wp_smoke_default_requires", "function": "dead", "file": "s.c", "line": 5, "smoke": true, "passed": true},
        {"goal": "typed_dead_wp_smoke_dead_code_s5", "property": "dead_wp_smoke_dead_code_s5", "function": "dead", "file": "s.c", "line": 6, "smoke": true, "passed": false},
        {"goal": "typed_vac_wp_smoke_default_requires", "property": "vac_wp_smoke_default_requires", "function": "vac", "file": "s.c", "line": 2, "smoke": true, "passed": false},
        {"goal": "typed_vac_ensures", "property": "vac_ensures", "function": "vac", "file": "s.c", "line": 1, "smoke": false, "passed": true},
    ]);
    let detail = parse_smoke_report(&report);
    assert_eq!(detail.len(), 2, "{detail:?}");

    let wp = json!({"smoke_probe": {
        "ran": true, "passed": 2, "total": 4, "failed": ["typed_dead_wp_smoke_dead_code_s5"],
        "failed_detail": detail,
    }});
    let gaps = smoke_test_gaps(true, &wp);
    assert_eq!(gaps[0]["code"], "SMOKE_TEST_FAILED");
    assert_eq!(gaps[0]["by_kind"], json!({"contract_vacuous": 1, "unreachable_code": 1, "unclassified": 0}));

    // Without a readable report the split is absent, not zero.
    let wp = json!({"smoke_probe": {"ran": true, "passed": 3, "total": 4, "failed": [], "failed_detail": null}});
    assert!(smoke_test_gaps(true, &wp)[0].get("by_kind").is_none());
}

/// The verdict by target never says more than the verdict: a whole-run gap
/// blocks all three, and a goal-level gap blocks only its own target.
#[test]
fn established_splits_the_verdict_without_upgrading_it() {
    use frama_c_mcp::mcp::server::checkgaps::{established_by_target, goal_target};
    assert_eq!(goal_target("typed_f_assert_rte_mem_access"), "memory_safety");
    assert_eq!(goal_target("typed_f_terminates"), "termination");
    assert_eq!(goal_target("typed_f_loop_variant_decrease"), "termination");
    assert_eq!(goal_target("typed_f_ensures"), "functional");

    let goals = json!([
        {"wpo": "typed_f_assert_rte_mem_access", "stable_goal_id": "a", "normalized_status": "valid"},
        {"wpo": "typed_f_ensures", "stable_goal_id": "b", "normalized_status": "valid"},
        {"wpo": "typed_f_terminates", "stable_goal_id": "c", "normalized_status": "timeout"},
        {"wpo": "typed_f_wp_smoke_default_requires", "smoke": true, "normalized_status": "timeout"},
    ]);
    let timeout_on_c = json!({"code": "PROVER_TIMEOUT", "stable_goal_id": "c"});
    let established = established_by_target(&goals, std::slice::from_ref(&timeout_on_c));
    assert_eq!(established["memory_safety"]["holds"], true, "{established}");
    assert_eq!(established["functional"]["holds"], true, "{established}");
    assert_eq!(established["termination"]["holds"], false, "{established}");
    assert_eq!(established["termination"]["open"], 1);

    // An axiom is about the whole run.
    let axiom = json!({"code": "ASSUMED_VALID"});
    let established = established_by_target(&goals, &[timeout_on_c, axiom]);
    for target in ["memory_safety", "functional", "termination"] {
        assert_eq!(established[target]["holds"], false, "{target}: {established}");
    }

    // No goals shows nothing.
    let none = established_by_target(&serde_json::Value::Null, &[]);
    assert_eq!(none["functional"], json!({"goals": 0, "open": 0, "holds": false}));
}

/// A pin matches by predicate text up to whitespace and operator spelling, in
/// the named scope and kind, and must be proved.
#[test]
fn pinned_properties_must_be_present_and_proved() {
    use frama_c_mcp::mcp::server::checkgaps::{normalize_predicate, pinned_property_gaps};
    use frama_c_mcp::mcp::types::PinnedProperty;
    assert_eq!(normalize_predicate("\\result ≥ 0 ∧ x ≢ 1", &[]), normalize_predicate("\\result>=0 && x != 1;", &[]));
    assert_eq!(normalize_predicate("\\result ≡ \\old(n) * \\old( n )", &["n"]), normalize_predicate("\\result == n * n", &["n"]));
    // A global keeps its \old, so a weakened "g == g" does not match it.
    assert_ne!(normalize_predicate("g ≡ \\old(g)", &["n"]), normalize_predicate("g == g", &["n"]));

    let rows = vec![
        json!({"predicate": "\\result ≥ 0", "kind": "ensures", "scope": "#F1", "status": "valid"}),
        json!({"predicate": "x ≢ 0", "kind": "ensures", "scope": "#F1", "status": "unknown"}),
    ];
    let scopes: std::collections::HashMap<String, String> =
        [("f".to_string(), "#F1".to_string()), ("g".to_string(), "#F2".to_string())].into();
    let formals: std::collections::HashMap<String, Vec<String>> = [("#F1".to_string(), vec!["x".to_string()])].into();
    let pin = |predicate: &str, function: Option<&str>, kind: Option<&str>| PinnedProperty {
        predicate: predicate.to_string(),
        function: function.map(str::to_string),
        kind: kind.map(str::to_string),
    };

    assert!(pinned_property_gaps(&[pin("\\result >= 0", Some("f"), Some("ensures"))], &rows, &scopes, &formals).is_empty());
    let codes = |pins: &[PinnedProperty]| -> Vec<String> {
        pinned_property_gaps(pins, &rows, &scopes, &formals)
            .iter()
            .map(|g| g["code"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(codes(&[pin("x != 0", None, None)]), ["PINNED_PROPERTY_NOT_PROVED"]);
    // "\old" is unwrapped only in a postcondition, where the printer adds it.
    let asserted = vec![json!({"predicate": "x ≡ x", "kind": "assert", "scope": "#F1", "status": "valid"})];
    assert_eq!(
        pinned_property_gaps(&[pin("x == \\old(x)", Some("f"), None)], &asserted, &scopes, &formals)[0]["code"],
        "PINNED_PROPERTY_MISSING",
        "a weakened assert must not match"
    );
    assert_eq!(codes(&[pin("\\result > 0", None, None)]), ["PINNED_PROPERTY_MISSING"]);
    assert_eq!(codes(&[pin("\\result >= 0", Some("g"), None)]), ["PINNED_PROPERTY_MISSING"], "wrong scope");
    assert_eq!(codes(&[pin("\\result >= 0", Some("nope"), None)]), ["PINNED_PROPERTY_MISSING"], "unknown function");
    assert_eq!(codes(&[pin("\\result >= 0", None, Some("requires"))]), ["PINNED_PROPERTY_MISSING"], "wrong kind");
}

/// A harness property is encoded by what its precondition says: an error
/// function by "requires \false", __VERIFIER_assert by its own parameter
/// being nonzero. Codex found both weaker rules unsound: "cond >= 0" lets
/// "__VERIFIER_assert(0)" through, and "1 == 1" constrains nothing.
#[test]
fn a_harness_property_is_encoded_only_by_a_precondition_that_states_it() {
    use frama_c_mcp::mcp::server::checkgaps::harness_encoding;
    let error = vec![("reach_error".to_string(), "#F1".to_string(), vec![])];
    let assert = vec![("__VERIFIER_assert".to_string(), "#F2".to_string(), vec!["cond".to_string()])];
    let requires = |scope: &str, predicate: &str| json!({"kind": "requires", "scope": scope, "predicate": predicate});
    let encoded = |present: &[(String, String, Vec<String>)], rows: &[serde_json::Value]| {
        harness_encoding(present, rows)[0].1
    };

    assert!(encoded(&error, &[requires("#F1", "\\false")]));
    assert!(!encoded(&error, &[requires("#F1", "\\true")]), "trivially true");
    assert!(!encoded(&error, &[requires("#F1", "1 ≡ 1")]), "a tautology");
    assert!(!encoded(&error, &[]), "no requires");
    assert!(!encoded(&error, &[requires("#F2", "\\false")]), "another function's requires");

    for spelling in ["cond ≢ 0", "\\old(cond) != 0", "cond", "0 != cond"] {
        assert!(encoded(&assert, &[requires("#F2", spelling)]), "{spelling}");
    }
    assert!(!encoded(&assert, &[requires("#F2", "cond ≥ 0")]), "lets __VERIFIER_assert(0) through");
    assert!(!encoded(&assert, &[requires("#F2", "1 ≡ 1")]), "a tautology");
}

/// The error functions decide, and all of them must be encoded: an encoded
/// assert says nothing about a direct "reach_error()" elsewhere.
#[test]
fn an_encoded_assert_does_not_cover_a_direct_error_call() {
    use frama_c_mcp::mcp::server::checkgaps::reachability_property_gap;
    let pairs = |items: &[(&str, bool)]| -> Vec<(String, bool)> {
        items.iter().map(|(n, e)| (n.to_string(), *e)).collect()
    };
    assert!(reachability_property_gap(&pairs(&[("__VERIFIER_assert", true), ("reach_error", false)])).is_some());
    assert!(reachability_property_gap(&pairs(&[("__VERIFIER_assert", false), ("reach_error", true)])).is_none());
    assert!(reachability_property_gap(&pairs(&[("__VERIFIER_assert", true)])).is_none(), "no error function to reach");
    assert!(reachability_property_gap(&pairs(&[("__VERIFIER_assert", false)])).is_some());
    let gap = reachability_property_gap(&pairs(&[("reach_error", true), ("__VERIFIER_error", false)])).expect("one error function unencoded");
    let names: Vec<&str> = gap["functions"].as_array().unwrap().iter().filter_map(|f| f["function"].as_str()).collect();
    assert_eq!(names, ["__VERIFIER_error"]);
}

/// A compilation database "command" is a shell command line, so a quoted
/// flag is still the flag. Split on whitespace, "'-fwrapv'" kept its quotes
/// and the dropped-flag gap went unreported.
#[test]
fn a_quoted_flag_in_a_compile_command_is_still_seen() {
    use frama_c_mcp::mcp::server::project::{compile_database_dropped_flags, shell_words};
    assert_eq!(shell_words(r#"cc '-fwrapv' "-DNAME=a b" -I\ dir x.c"#), ["cc", "-fwrapv", "-DNAME=a b", "-I dir", "x.c"]);
    assert_eq!(shell_words(r#"cc -D'X="1"' """#), ["cc", r#"-DX="1""#, ""]);
    let entries = json!([{"file": "a.c", "command": "cc '-fwrapv' \"-funsigned-char\" -c a.c"}]);
    let dropped = compile_database_dropped_flags(entries.as_array().unwrap());
    let names: Vec<&String> = dropped.as_object().unwrap().keys().collect();
    assert_eq!(names, ["-funsigned-char", "-fwrapv"], "{dropped}");
}

#[test]
fn summary_keeps_one_valid_under_hyp_entry_per_goal_with_only_open_hypotheses() {
    let rests_on = |id: &str, root: &str| {
        json!({
            "code": "VALID_UNDER_HYP",
            "reason": "r",
            "stable_goal_id": id,
            "hypotheses": [
                {"property": root, "raw_status": "unknown", "normalized_status": "unknown",
                 "counts_as_progress": false, "vacuous": false},
                {"property": "#p9", "raw_status": "valid", "normalized_status": "valid",
                 "counts_as_progress": true, "vacuous": false},
            ],
        })
    };
    let mut incomplete = json!([
        {"code": "EVA_NOT_REQUESTED"},
        rests_on("sg_a", "#p1"),
        rests_on("sg_b", "#p2"),
    ]);
    frama_c_mcp::mcp::server::checkgaps::slim_valid_under_hyp(&mut incomplete);

    // Same entries in the same order: only the hypotheses shrink.
    let entries = incomplete.as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0], json!({"code": "EVA_NOT_REQUESTED"}));
    assert_eq!(entries[1]["stable_goal_id"], "sg_a");
    assert_eq!(
        entries[1]["hypotheses"],
        json!([{"property": "#p1", "normalized_status": "unknown"}])
    );
    assert_eq!(entries[2]["hypotheses"][0]["property"], "#p2");

    // The dropped established hypothesis is counted, so an empty or short list
    // cannot be read as "there were none".
    assert_eq!(entries[1]["hypotheses_established"], 1);
}

/// With EVA not requested the alarms table is null, and check used to judge no
/// axiom at all. The trusted base is read from the property table instead.
#[test]
fn a_wp_only_run_still_reports_assumed_axioms() {
    use frama_c_mcp::mcp::server::checkgaps::unreviewed_assumption_gaps;
    let table = json!([
        {"kind": "axiom", "descr": "axiom\nshl_mul", "status": "considered_valid", "property": "#p1"},
        {"kind": "assert", "descr": "assert rte,mem_access", "status": "unknown", "property": "#p2"},
        {"kind": "ensures", "descr": "ensures", "status": "valid", "property": "#p3"},
    ]);
    let gaps = unreviewed_assumption_gaps(&table, &json!([]), true);
    assert_eq!(gaps.len(), 1, "{gaps:?}");
    assert_eq!(gaps[0]["code"], "ASSUMED_VALID");
    assert_eq!(gaps[0]["property"], "#p1");
    assert!(unreviewed_assumption_gaps(&json!(null), &json!([]), true).is_empty());
}

/// A WP-only run reads the rest of what the table says WP will not revisit: a
/// disproved clause, an inconsistent one, and a lemma nothing proved. A lemma a
/// goal discharged, and a valid clause, stay quiet.
#[test]
fn a_wp_only_run_reports_disproved_inconsistent_and_unproved_lemma_rows() {
    use frama_c_mcp::mcp::server::checkgaps::unreviewed_assumption_gaps;
    let table = json!([
        {"kind": "ensures", "descr": "ensures", "status": "invalid", "property": "#p1"},
        {"kind": "assert", "descr": "assert", "status": "inconsistent", "property": "#p2"},
        {"kind": "lemma", "descr": "lemma l", "status": "unknown", "property": "#p3"},
        {"kind": "lemma", "descr": "lemma ok", "status": "valid", "property": "#p4"},
        {"kind": "ensures", "descr": "ensures", "status": "valid", "property": "#p5"},
    ]);
    let gaps = unreviewed_assumption_gaps(&table, &json!([]), true);
    let codes: Vec<_> = gaps.iter().map(|gap| gap["code"].as_str().unwrap()).collect();
    assert_eq!(codes, ["PROPERTY_DISPROVED", "PROPERTY_INCONSISTENT", "LEMMA_NOT_PROVED"], "{gaps:?}");
}

/// A VALID_UNDER_HYP entry with no resolved hypothesis list still says how many
/// it dropped, so the field is on every summary entry.
#[test]
fn a_summary_entry_without_a_hypothesis_list_reports_zero_established() {
    let mut incomplete = json!([{"code": "VALID_UNDER_HYP", "hypotheses": null}]);
    frama_c_mcp::mcp::server::checkgaps::slim_valid_under_hyp(&mut incomplete);
    assert_eq!(incomplete[0]["hypotheses_established"], 0);
}
