use frama_c_mcp::mcp::server::recipe::{interpret, normalize_argv, resolve_path, SpanKind};
use frama_c_mcp::state::InertOmission;

fn argv(tokens: &[&str]) -> Vec<String> {
    tokens.iter().map(|t| t.to_string()).collect()
}

fn omit(tokens: &[&str], measured: &str) -> InertOmission {
    InertOmission { tokens: argv(tokens), measured: measured.to_string() }
}

// The sched-smoke command exactly as its gate spells it, which repeats the
// prover option and carries both options the socket route cannot apply.
fn sched_smoke() -> Vec<String> {
    argv(&[
        "-machdep", "gcc_x86_32", "-no-warn-unaligned-pointer", "-wp", "-wp-rte",
        "-wp-prover", "alt-ergo,z3", "-wp-timeout", "5",
        "-wp-warn-key", "pedantic-assigns=inactive",
        "-cpp-extra-args=-I ../../include -I /abs/arch -DAC_CONFIG_WAITQ=1 -DCONFIG_EVENT_LOG=0",
        "-wp-prover", "z3", "-wp-model", "Typed+cast", "-wp-smoke-tests",
        "-wp-prop=-@terminates", "-wp-fct", "_ac_sched_pop_prio_unlocked,ac_event_log",
        "sched-driver.c",
    ])
}

#[test]
fn a_native_vector_becomes_settings_and_names_what_it_could_not_apply() {
    let out = interpret(&sched_smoke(), "tools/frama-c", &[]).unwrap();
    let s = &out.settings;
    assert_eq!(s.machdep.as_deref(), Some("gcc_x86_32"));
    assert!(s.rte && s.smoke && s.smoke_dead_call);
    assert_eq!(s.provers, ["alt-ergo", "z3", "z3"]);
    assert_eq!(s.timeout, Some(5));
    assert_eq!(s.model.as_deref(), Some("Typed+cast"));
    assert_eq!(s.prop.as_deref(), Some("-@terminates"));
    assert_eq!(s.functions, ["_ac_sched_pop_prio_unlocked", "ac_event_log"]);
    assert_eq!(s.files, ["tools/frama-c/sched-driver.c"]);
    assert_eq!(s.include_paths, ["tools/frama-c/../../include", "/abs/arch"]);
    assert_eq!(s.defines, ["AC_CONFIG_WAITQ=1", "CONFIG_EVENT_LOG=0"]);

    let prover_kinds: Vec<&SpanKind> = out
        .spans
        .iter()
        .filter(|sp| sp.tokens.first().is_some_and(|t| t == "-wp-prover"))
        .map(|sp| &sp.kind)
        .collect();
    assert_eq!(prover_kinds, [&SpanKind::Applied, &SpanKind::Applied]);

    let unreproduced: Vec<Vec<String>> = out.unreproduced().iter().map(|sp| sp.tokens.clone()).collect();
    // The property filter is flagged too: the vector is a smoke run, and the
    // smoke probe runs without one (architecture decision 12).
    assert_eq!(
        unreproduced,
        [
            argv(&["-no-warn-unaligned-pointer"]),
            argv(&["-wp-warn-key", "pedantic-assigns=inactive"]),
            argv(&["-wp-prop=-@terminates"]),
        ]
    );
}

#[test]
fn a_prover_removal_updates_the_list_accumulated_across_options() {
    let vector = argv(&["-wp", "-wp-prover", "alt-ergo,z3,z3", "-wp-prover=-z3,+none", "a.c"]);
    let out = interpret(&vector, "r", &[]).unwrap();
    assert_eq!(out.settings.provers, ["alt-ergo", "none"]);
    assert!(out.unreproduced().is_empty());
}

// The list a removal acts on starts from WP's default, which the interpreter
// does not hold, so a removal of anything the vector did not add is refused
// and leaves the settings as they were.
#[test]
fn a_prover_removal_without_a_prior_addition_is_not_applied() {
    let out = interpret(&argv(&["-wp", "-wp-prover=-alt-ergo", "a.c"]), "r", &[]).unwrap();
    assert!(out.settings.provers.is_empty());
    assert_eq!(out.unreproduced().len(), 1);
    let out = interpret(&argv(&["-wp", "-wp-prover=z3,-cvc5,+none", "a.c"]), "r", &[]).unwrap();
    assert!(out.settings.provers.is_empty(), "the option is applied whole or not at all");
    assert_eq!(out.unreproduced().len(), 1);
}

// The deviation matcher counts an option's operands with operand_count while
// the interpreter reads them with its own match, so the two are tied here: for
// every known option the first span the interpreter returns is the option and
// exactly the operands operand_count names.
#[test]
fn operand_count_agrees_with_the_spans_the_interpreter_reads() {
    use frama_c_mcp::mcp::server::recipe::operand_count;
    let options: [(&str, Option<&str>); 17] = [
        ("-wp", None),
        ("-no-wp", None),
        ("-wp-rte", None),
        ("-wp-smoke-tests", None),
        ("-wp-no-smoke-dead-call", None),
        ("-warn-unsigned-overflow", None),
        ("-warn-unsigned-downcast", None),
        ("-warn-invalid-pointer", None),
        ("-no-warn-unaligned-pointer", None),
        ("-wp-timeout", Some("5")),
        ("-wp-prover", Some("z3")),
        ("-wp-model", Some("Typed")),
        ("-machdep", Some("gcc_x86_32")),
        ("-wp-prop", Some("a")),
        ("-wp-fct", Some("f")),
        ("-inline-calls", Some("f")),
        ("-wp-warn-key", Some("k=v")),
    ];
    for (option, operand) in options {
        let mut vector = vec!["-wp", option];
        vector.extend(operand);
        vector.push("a.c");
        let out = interpret(&argv(&vector), "r", &[]).unwrap();
        let span = out.spans.iter().find(|s| s.tokens[0] == option).expect(option);
        assert_eq!(span.tokens.len(), 1 + operand_count(option), "{option}");
        assert_eq!(operand_count(option), usize::from(operand.is_some()), "{option}");
    }
    assert_eq!(operand_count("-wp-timeout=5"), 0, "an attached value is in its own token");
    assert_eq!(operand_count("-unknown-option"), 0);
}

// Frama-C reads an empty entry as something: no prover, no goal, or an abort.
// Dropping it would run a different command and still call it applied.
#[test]
fn an_empty_list_entry_is_never_applied_as_if_it_were_absent() {
    for option in [
        ["-wp-prover=+", "a.c"],
        ["-wp-prover=alt-ergo,", "a.c"],
        ["-wp-prop=,", "a.c"],
        ["-wp-fct=,", "a.c"],
        ["-wp-fct=f,,g", "a.c"],
        ["-inline-calls=f,,g", "a.c"],
    ] {
        let vector = argv(&["-wp", option[0], option[1]]);
        let out = interpret(&vector, "r", &[]).unwrap();
        assert_eq!(out.unreproduced().len(), 1, "{option:?}");
    }
    let out = interpret(&argv(&["-wp", "-wp-fct=f,g", "-wp-prop=a,b", "a.c"]), "r", &[]).unwrap();
    assert!(out.unreproduced().is_empty());
    assert_eq!(out.settings.functions, ["f", "g"]);
}

// A quoted operand is not an include directory or a define, whichever form
// carries it, so the separate-operand form does not apply it either.
#[test]
fn a_quoted_preprocessor_operand_is_not_applied_in_the_separate_form() {
    let out = interpret(&argv(&["-wp", "-cpp-extra-args", "-I \"dir\" -D X", "a.c"]), "r", &[]).unwrap();
    assert!(out.settings.include_paths.is_empty(), "{:?}", out.settings.include_paths);
    assert_eq!(out.settings.defines, ["X"], "the unquoted pair after it is still applied");
    assert!(out.spans.iter().any(|s| matches!(s.kind, SpanKind::Unsupported(_))));
}

// Naming an unapplied option with its measurement is what keeps a run's
// evidence true, so the span carries the text and stops counting.
#[test]
fn a_measured_omission_is_inert_and_no_longer_unreproduced() {
    let inert = [
        omit(&["-no-warn-unaligned-pointer"], "sched-pop 80/80 with and without it"),
        omit(&["-wp-warn-key", "pedantic-assigns=inactive"], "80/80 either way"),
        omit(&["-wp-prop=-@terminates"], "16/22 with and without it, same five failed lines"),
    ];
    let out = interpret(&sched_smoke(), "r", &inert).unwrap();
    assert!(out.unreproduced().is_empty());
    let inerts: Vec<&SpanKind> = out.spans.iter().map(|s| &s.kind).filter(|k| matches!(k, SpanKind::Inert(_))).collect();
    assert_eq!(inerts.len(), 3);
    assert_eq!(inerts[0], &SpanKind::Inert("sched-pop 80/80 with and without it".to_string()));
}

// No token dropped, reordered or duplicated, including inside the cpp value.
#[test]
fn the_spans_conserve_the_normalized_vector() {
    for vector in [
        sched_smoke(),
        argv(&["-cpp-extra-args", "-I a -DX=1 -include h.h", "-wp", "-bogus", "stray", "x.c"]),
        argv(&["-wp-timeout=7", "-wp-prop", "p", "x.c"]),
    ] {
        let out = interpret(&vector, "r", &[]).unwrap();
        let flat: Vec<String> = out.spans.iter().flat_map(|s| s.tokens.clone()).collect();
        assert_eq!(flat, normalize_argv(&vector), "{vector:?}");
    }
}

#[test]
fn an_absent_flag_is_a_setting_not_an_omission() {
    let out = interpret(&argv(&["-wp", "x.c"]), "r", &[]).unwrap();
    let s = &out.settings;
    assert!(!s.rte && !s.smoke && !s.warn_invalid_pointer);
    assert!(!s.warn_unsigned_overflow && !s.warn_unsigned_downcast);
    assert!(s.smoke_dead_call, "WP's default is dead-call goals on");
    assert_eq!(s.timeout, None);
    assert!(out.unreproduced().is_empty());
}

#[test]
fn inlining_and_the_dead_call_flag_are_settings() {
    let out = interpret(
        &argv(&["-inline-calls", "_ac_channel_unbind_message", "-wp-smoke-tests", "-wp-no-smoke-dead-call", "c.c"]),
        "r",
        &[],
    )
    .unwrap();
    assert_eq!(out.settings.inline_calls, ["_ac_channel_unbind_message"]);
    assert!(out.settings.smoke && !out.settings.smoke_dead_call);
    assert!(out.unreproduced().is_empty());
}

// An operand is read by the option that owns it: a file-looking operand is not
// a source, and an unknown option cannot swallow the next token silently.
#[test]
fn an_operand_is_never_read_as_a_source_file() {
    let out = interpret(&argv(&["-wp-model", "m.c", "real.c"]), "r", &[]).unwrap();
    assert_eq!(out.settings.files, ["r/real.c"]);
    assert_eq!(out.settings.model.as_deref(), Some("m.c"));

    let out = interpret(&argv(&["-mystery", "operand", "real.c"]), "r", &[]).unwrap();
    assert_eq!(out.unreproduced().len(), 2, "the option and its operand are both flagged");
    assert_eq!(out.settings.files, ["r/real.c"]);
}

#[test]
fn only_the_two_cpp_forms_are_carried() {
    let out = interpret(&argv(&["-cpp-extra-args=-Iinc -D X=2 -include h.h -std=c99 \"-DQ=1\"", "a.c"]), "r", &[]).unwrap();
    assert_eq!(out.settings.include_paths, ["r/inc"]);
    assert_eq!(out.settings.defines, ["X=2"]);
    let unsupported: Vec<String> = out
        .spans
        .iter()
        .filter(|s| matches!(s.kind, SpanKind::Unsupported(_)))
        .flat_map(|s| s.tokens.clone())
        .collect();
    assert_eq!(unsupported, ["-include", "h.h", "-std=c99", "\"-DQ=1\""]);
}

#[test]
fn the_unsigned_checks_travel_as_a_pair() {
    let both = interpret(&argv(&["-warn-unsigned-overflow", "-warn-unsigned-downcast", "a.c"]), "r", &[]).unwrap();
    assert!(both.unreproduced().is_empty());
    assert!(both.settings.warn_unsigned_overflow && both.settings.warn_unsigned_downcast);

    let lone = interpret(&argv(&["-warn-unsigned-overflow", "a.c"]), "r", &[]).unwrap();
    let flagged: Vec<Vec<String>> = lone.unreproduced().iter().map(|s| s.tokens.clone()).collect();
    assert_eq!(flagged, [argv(&["-warn-unsigned-overflow"])]);
}

#[test]
fn an_unreadable_vector_is_an_error_naming_the_token() {
    let err = |tokens: &[&str], inert: &[InertOmission]| interpret(&argv(tokens), "r", inert).unwrap_err().to_string();
    assert!(err(&["-wp-timeout"], &[]).contains("no operand"));
    assert!(err(&["-wp-timeout", "-wp"], &[]).contains("is an option, not its operand"));
    assert!(err(&["-wp-timeout", "soon", "a.c"], &[]).contains("whole number"));
    assert!(err(&["-wp-timeout", "5", "-wp-timeout", "6", "a.c"], &[]).contains("twice"));
    assert!(err(&["-wp-model", "A", "-wp-model", "B", "a.c"], &[]).contains("twice"));
    assert!(err(&["-cpp-extra-args"], &[]).contains("no operand"));

    // The same value twice is harmless.
    assert!(interpret(&argv(&["-wp-timeout", "5", "-wp-timeout", "5", "a.c"]), "r", &[]).is_ok());

    // A measurement cannot excuse an option the server applies, and cannot
    // reach inside a preprocessor argument.
    assert!(err(&["-wp-rte", "a.c"], &[omit(&["-wp-rte"], "m")]).contains("which this server applies"));
    assert!(err(&["-cpp-extra-args=-DX", "a.c"], &[omit(&["-cpp-extra-args=-DX"], "m")]).contains("preprocessor"));
    assert!(err(&["-wp", "a.c"], &[omit(&["-nope"], "m")]).contains("does not occur"));
}

#[test]
fn paths_resolve_against_the_root_without_normalizing() {
    assert_eq!(resolve_path("tools/frama-c", "../x.h"), "tools/frama-c/../x.h");
    assert_eq!(resolve_path("tools/frama-c/", "x.c"), "tools/frama-c/x.c");
    assert_eq!(resolve_path("tools", "/abs/x.c"), "/abs/x.c");
    assert_eq!(resolve_path("", "x.c"), "x.c");
}

use frama_c_mcp::mcp::server::recipe::{
    argv_digest, check_expectations, recipe_identity, recipe_result, reproduced, Observed,
    RECIPE_GOALS_BELOW_FLOOR, RECIPE_GOALS_UNPROVED, RECIPE_UNREACHABLE_MISMATCH,
    RECIPE_SMOKE_INCOMPLETE, RECIPE_UNREACHABLE_UNMEASURED,
};
use frama_c_mcp::state::{Deviation, RecipeExpect};

fn seen(complete: bool, goals: usize, valid: usize) -> Observed {
    Observed { complete, goals, valid, ..Default::default() }
}

fn codes(expect: &RecipeExpect, smoke: bool, o: &Observed) -> Vec<&'static str> {
    check_expectations(expect, smoke, o).iter().map(|f| f.code).collect()
}

// Every goal valid is implicit, because the native gate fails otherwise, and an
// unfinished run is never a pass whatever its counts say.
#[test]
fn a_proof_run_must_be_complete_valid_and_above_its_floor() {
    let floor = RecipeExpect { min_goals: Some(80), unreachable: None };
    assert!(codes(&floor, false, &seen(true, 80, 80)).is_empty());
    assert_eq!(codes(&floor, false, &seen(true, 80, 79)), [RECIPE_GOALS_UNPROVED]);
    assert_eq!(codes(&floor, false, &seen(false, 80, 80)), [RECIPE_GOALS_UNPROVED]);
    assert_eq!(codes(&floor, false, &seen(true, 79, 79)), [RECIPE_GOALS_BELOW_FLOOR]);
    assert_eq!(
        codes(&floor, false, &seen(true, 10, 9)),
        [RECIPE_GOALS_UNPROVED, RECIPE_GOALS_BELOW_FLOOR]
    );

    // No floor declared: still all valid, and 0 of 0 is not refused by itself.
    let none = RecipeExpect::default();
    assert_eq!(codes(&none, false, &seen(true, 5, 4)), [RECIPE_GOALS_UNPROVED]);
    assert!(codes(&none, false, &seen(true, 0, 0)).is_empty());
}

#[test]
fn a_smoke_run_compares_the_probe_count_and_needs_a_real_zero() {
    let five = RecipeExpect { min_goals: None, unreachable: Some(5) };
    let probe = |failed: Option<usize>| Observed { complete: true, smoke_failed: failed, ..Default::default() };
    assert!(codes(&five, true, &probe(Some(5))).is_empty());
    assert_eq!(codes(&five, true, &probe(Some(6))), [RECIPE_UNREACHABLE_MISMATCH]);
    assert_eq!(codes(&five, true, &probe(None)), [RECIPE_UNREACHABLE_UNMEASURED]);

    let zero = RecipeExpect { min_goals: None, unreachable: Some(0) };
    assert!(codes(&zero, true, &probe(Some(0))).is_empty());
    assert_eq!(codes(&zero, true, &probe(None)), [RECIPE_UNREACHABLE_UNMEASURED], "no observation is not zero");

    assert!(codes(&RecipeExpect::default(), true, &probe(None)).is_empty());
    let failed = Observed { complete: false, ..probe(Some(0)) };
    assert_eq!(codes(&RecipeExpect::default(), true, &failed), [RECIPE_SMOKE_INCOMPLETE]);
    assert_eq!(codes(&zero, true, &failed), [RECIPE_SMOKE_INCOMPLETE]);
}

#[test]
fn a_recipe_result_separates_reproduction_from_the_gate() {
    let vector = argv(&["-wp", "-wp-rte", "-no-warn-unaligned-pointer", "a.c"]);
    let measured = [omit(&["-no-warn-unaligned-pointer"], "80/80 either way")];
    let interpreted = interpret(&vector, "r", &measured).unwrap();
    let identity = recipe_identity("sched", "pop", &vector, &vector, &[], &measured);
    assert_eq!(identity["argv_digest"], identity["executed_argv_digest"]);
    assert_eq!(identity["inert_omissions"][0]["measured"], "80/80 either way");

    let expect = RecipeExpect { min_goals: Some(2), unreachable: None };
    let good = seen(true, 3, 3);
    let result = recipe_result(&identity, &interpreted, &[], &expect, Some(&good), &check_expectations(&expect, false, &good), serde_json::json!({}));
    assert_eq!(result["evidence"], true, "an inert omission keeps evidence");
    assert_eq!(result["verdict"]["reproduced"], true);
    assert_eq!(result["unreproduced_options"], serde_json::json!([]));

    // The same run without the measurement is exploratory, though its gate holds.
    let bare = interpret(&vector, "r", &[]).unwrap();
    let result = recipe_result(&identity, &bare, &[], &expect, Some(&good), &[], serde_json::json!({}));
    assert_eq!((result["verdict"]["reproduced"].clone(), result["verdict"]["gate"].clone()), (false.into(), true.into()));
    assert_eq!(result["evidence"], false);
    assert_eq!(result["unreproduced_options"], serde_json::json!([["-no-warn-unaligned-pointer"]]));

    // A failing gate on a faithful run, and a run that never executed.
    let bad = seen(true, 3, 2);
    let failures = check_expectations(&expect, false, &bad);
    let result = recipe_result(&identity, &interpreted, &[], &expect, Some(&bad), &failures, serde_json::json!({}));
    assert_eq!((result["verdict"]["reproduced"].clone(), result["verdict"]["gate"].clone()), (true.into(), false.into()));
    assert_eq!(result["evidence"], false);
    let not_run = recipe_result(&identity, &interpreted, &[], &expect, None, &[], serde_json::json!({}));
    assert_eq!((not_run["executed"].clone(), not_run["evidence"].clone()), (false.into(), false.into()));
    assert!(not_run["observed"].is_null());
}

#[test]
fn a_deviation_makes_the_run_unfaithful_and_changes_the_executed_digest() {
    let vector = argv(&["-wp-timeout", "5", "a.c"]);
    let executed = argv(&["-wp-timeout", "10", "a.c"]);
    let deviation = Deviation {
        replace: argv(&["-wp-timeout", "5"]),
        with: argv(&["-wp-timeout", "10"]),
        reason: "investigating a timeout".to_string(),
    };
    let interpreted = interpret(&executed, "r", &[]).unwrap();
    assert!(!reproduced(&interpreted, std::slice::from_ref(&deviation)));
    assert!(reproduced(&interpreted, &[]));
    let identity = recipe_identity("t", "r", &vector, &executed, std::slice::from_ref(&deviation), &[]);
    assert_ne!(identity["argv_digest"], identity["executed_argv_digest"]);
    assert_eq!(identity["deviations"][0]["reason"], "investigating a timeout");
    assert_eq!(argv_digest(&vector), argv_digest(&vector));
    assert_ne!(argv_digest(&vector), argv_digest(&executed));
}
