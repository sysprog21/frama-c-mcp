//! Reading a native Frama-C argument vector as the settings this server can
//! apply, and saying exactly which tokens it cannot.
//!
//! Pure: no I/O, no locks, no process. The interpreter exists so a recipe's
//! vector stays the one description of a run. Every token ends up in exactly
//! one span, so what was applied and what was not can be read off the result
//! rather than inferred from a settings object that might have dropped
//! something quietly.

use crate::state::{omission_spans, Deviation, InertOmission, RecipeExpect};
use serde_json::{json, Value};

/// What became of one stretch of the vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpanKind {
    /// Turned into a setting.
    Applied,

    /// A known option this server has no setting for, or a token it does not
    /// know. The reason says which.
    Unreproduced(String),

    /// Inside the preprocessor argument and not one of the two forms this
    /// server carries.
    Unsupported(String),

    /// Unreproduced, but the recipe lists it with a measurement that it does
    /// not change the goal set. The text is that measurement.
    Inert(String),
}

/// Consecutive tokens of the normalized vector and what became of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub tokens: Vec<String>,
    pub kind: SpanKind,
}

/// Every setting a run can state, with the defaults of an absent flag.
///
/// An absent flag is a setting, not an omission: the unsigned and pointer
/// switches are off and dead-call smoke goals are on unless the vector says
/// otherwise, which is what the native command does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSettings {
    pub wp: bool,
    pub files: Vec<String>,
    pub include_paths: Vec<String>,
    pub defines: Vec<String>,
    pub machdep: Option<String>,
    pub inline_calls: Vec<String>,
    pub rte: bool,
    pub warn_unsigned_overflow: bool,
    pub warn_unsigned_downcast: bool,
    pub warn_invalid_pointer: bool,
    pub model: Option<String>,
    pub provers: Vec<String>,
    pub timeout: Option<u32>,
    pub prop: Option<String>,
    pub functions: Vec<String>,
    pub smoke: bool,
    pub smoke_dead_call: bool,
}

impl Default for RunSettings {
    fn default() -> Self {
        Self {
            wp: false,
            files: Vec::new(),
            include_paths: Vec::new(),
            defines: Vec::new(),
            machdep: None,
            inline_calls: Vec::new(),
            rte: false,
            warn_unsigned_overflow: false,
            warn_unsigned_downcast: false,
            warn_invalid_pointer: false,
            model: None,
            provers: Vec::new(),
            timeout: None,
            prop: None,
            functions: Vec::new(),
            smoke: false,
            smoke_dead_call: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interpreted {
    pub settings: RunSettings,
    pub spans: Vec<Span>,
}

impl Interpreted {
    pub(super) fn mark_unapplied_provers(&mut self, unknown: &Value) {
        for span in &mut self.spans {
            if span.kind == SpanKind::Applied
                && span.tokens.first().is_some_and(|t| t == "-wp-prover" || t.starts_with("-wp-prover="))
            {
                span.kind = SpanKind::Unreproduced(format!("WP did not recognize prover selection {unknown}"));
            }
        }
    }

    /// The spans this server did not apply and no measurement excuses.
    pub fn unreproduced(&self) -> Vec<&Span> {
        self.spans
            .iter()
            .filter(|s| matches!(s.kind, SpanKind::Unreproduced(_) | SpanKind::Unsupported(_)))
            .collect()
    }

    pub fn validate_run(&self, expect: &RecipeExpect) -> Result<(), InterpretError> {
        let settings = &self.settings;
        if !settings.wp && settings.functions.is_empty() && settings.prop.as_ref().is_none_or(String::is_empty) {
            return Err(InterpretError("the vector must enable WP with -wp or a WP selection".to_string()));
        }
        if settings.files.is_empty() {
            return Err(InterpretError("the vector names no source file after deviations".to_string()));
        }
        let incompatible = match settings.smoke {
            true if expect.min_goals.is_some() => Some(("min_goals", "smoke")),
            false if expect.unreachable.is_some() => Some(("unreachable", "proof")),
            _ => None,
        };
        if let Some((field, mode)) = incompatible {
            return Err(InterpretError(format!("expect.{field} does not apply to a {mode} run")));
        }
        Ok(())
    }
}

/// A vector that cannot be read at all, naming the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterpretError(pub String);

impl std::fmt::Display for InterpretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

const CPP_OPTION: &str = "-cpp-extra-args";

/// How many operands a known option takes, or None for a token this does not
/// know. The two-operand cpp option is handled apart, because its attached form
/// carries its value in the same token.
fn arity(option: &str) -> Option<usize> {
    match option {
        "-wp" | "-no-wp" | "-wp-rte" | "-wp-smoke-tests" | "-wp-no-smoke-dead-call"
        | "-warn-unsigned-overflow" | "-warn-unsigned-downcast" | "-warn-invalid-pointer"
        | "-no-warn-unaligned-pointer" => Some(0),
        "-machdep" | "-wp-prover" | "-wp-timeout" | "-wp-model" | "-wp-prop" | "-wp-fct"
        | "-inline-calls" | "-wp-warn-key" => Some(1),
        _ => None,
    }
}

/// How many separate tokens after this option token are its operands, for the
/// options this interpreter knows. An attached form carries its value in the
/// same token, and an option it does not know is taken to have none, so the
/// caller must not read a following token as certainly an option or a file.
pub fn operand_count(token: &str) -> usize {
    if token == CPP_OPTION {
        1
    } else {
        arity(token).unwrap_or(0)
    }
}

/// A path as the vector means it: absolute stays, relative is read against the
/// recipe's root. Not normalized, so ".." survives into the spelling the load,
/// the profile comparison and the receipt all share.
pub fn resolve_path(root: &str, path: &str) -> String {
    if path.starts_with('/') || root.is_empty() {
        path.to_string()
    } else {
        format!("{}/{path}", root.trim_end_matches('/'))
    }
}

fn split_list(text: &str) -> Vec<String> {
    text.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

/// True when a comma list has an entry with nothing in it. Frama-C does not
/// drop such an entry the way a plain split would: an empty prover name turns
/// proving off, an empty property name selects no goal and an empty function
/// name aborts. A recipe cannot claim to have applied what it normalized.
fn has_empty_entry(operand: &str) -> bool {
    entries(operand).any(str::is_empty)
}

/// The entries of a WP list option, each with its leading blanks dropped.
fn entries(operand: &str) -> impl Iterator<Item = &str> {
    operand.split(',').map(str::trim_start)
}

fn apply_prover_list(provers: &mut Vec<String>, operand: &str) -> Option<&'static str> {
    if operand.contains('\\')
        || has_empty_entry(operand)
        || entries(operand).any(|p| {
            let name = p.strip_prefix(['+', '-']).unwrap_or(p);
            name.is_empty() || name.starts_with(['+', '-', '@']) || name.starts_with(char::is_whitespace)
        })
    {
        return Some("this prover list syntax cannot be reproduced");
    }
    // Frama-C applies additions and removals to the accumulated list, using
    // case-sensitive string equality for a removal before resolving names.
    // That list starts from WP's own default, which this interpreter does not
    // model, so a removal can only be applied to what the vector itself added.
    let mut accumulated = provers.clone();
    for entry in entries(operand) {
        if let Some(removed) = entry.strip_prefix('-') {
            let before = accumulated.len();
            accumulated.retain(|p| p != removed);
            if accumulated.len() == before {
                return Some("removing a prover the vector did not add cannot be reproduced");
            }
        } else {
            accumulated.push(entry.strip_prefix('+').unwrap_or(entry).to_string());
        }
    }
    *provers = accumulated;
    None
}

/// The vector with each preprocessor argument split into its pieces, which is
/// the sequence the spans of interpret concatenate to.
///
/// The attached form "-cpp-extra-args=S" becomes the token "-cpp-extra-args="
/// followed by the pieces of S; the separate form keeps its option token. No
/// token is dropped, reordered or duplicated.
pub fn normalize_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let token = &argv[i];
        if let Some(value) = token.strip_prefix("-cpp-extra-args=") {
            out.push("-cpp-extra-args=".to_string());
            out.extend(value.split_whitespace().map(String::from));
        } else if token == CPP_OPTION && i + 1 < argv.len() {
            out.push(token.clone());
            out.extend(argv[i + 1].split_whitespace().map(String::from));
            i += 1;
        } else {
            out.push(token.clone());
        }
        i += 1;
    }
    out
}

type Ranged = (Option<(usize, usize)>, Span);

/// Set a single-valued option; a second, different value is an error because
/// the later one does not win here.
fn set_once(slot: &mut Option<String>, value: &str, option: &str) -> Result<(), InterpretError> {
    match slot {
        Some(old) if old != value => Err(InterpretError(format!(
            "{option} is given twice with different values ({old:?}, {value:?}) and the later does not win"
        ))),
        _ => {
            *slot = Some(value.to_string());
            Ok(())
        }
    }
}

/// Apply one known option to the settings. Returns why it cannot be applied,
/// or None when it became a setting.
fn apply_option(
    settings: &mut RunSettings,
    option: &str,
    operand: &str,
) -> Result<Option<&'static str>, InterpretError> {
    match option {
        "-wp" => settings.wp = true,
        "-no-wp" => settings.wp = false,
        "-wp-rte" => settings.rte = true,
        "-wp-smoke-tests" => settings.smoke = true,
        "-wp-no-smoke-dead-call" => settings.smoke_dead_call = false,
        "-warn-invalid-pointer" => settings.warn_invalid_pointer = true,
        "-warn-unsigned-overflow" => settings.warn_unsigned_overflow = true,
        "-warn-unsigned-downcast" => settings.warn_unsigned_downcast = true,
        "-machdep" => set_once(&mut settings.machdep, operand, option)?,
        "-wp-model" => set_once(&mut settings.model, operand, option)?,
        "-wp-timeout" => {
            let seconds: u32 = operand.parse().map_err(|_| {
                InterpretError(format!("-wp-timeout needs a whole number of seconds, got {operand:?}"))
            })?;
            if settings.timeout.is_some_and(|old| old != seconds) {
                return Err(InterpretError(format!(
                    "-wp-timeout is given twice with different values (now {seconds})"
                )));
            }
            settings.timeout = Some(seconds);
        }
        "-wp-prover" => return Ok(apply_prover_list(&mut settings.provers, operand)),
        "-wp-prop" => {
            if operand.contains('\\') || has_empty_entry(operand) {
                return Ok(Some("property list escapes and empty entries cannot be reproduced"));
            }
            let names = entries(operand).collect::<Vec<_>>().join(",");
            settings.prop = Some(match settings.prop.take() {
                Some(old) if !old.is_empty() => format!("{old},{names}"),
                _ => names,
            });
        }
        "-wp-fct" => {
            if operand.contains('\\')
                || has_empty_entry(operand)
                || entries(operand).any(|f| f.starts_with(['+', '-', '@']))
            {
                return Ok(Some("function list escapes, modifiers and empty entries cannot be reproduced"));
            }
            settings.functions.extend(entries(operand).map(String::from));
        }
        "-inline-calls" => {
            if has_empty_entry(operand) {
                return Ok(Some("an empty entry in an inline list cannot be reproduced"));
            }
            settings.inline_calls.extend(split_list(operand));
        }
        "-no-warn-unaligned-pointer" => return Ok(Some("no setting on the socket route turns this check off")),
        "-wp-warn-key" => return Ok(Some("no setting on the socket route changes a warning category")),
        // arity() and this match name the same options; a mismatch is a defect
        // here, reported as an unreadable vector instead of aborting the server.
        other => return Err(InterpretError(format!("{other} is known but has no rule"))),
    }
    Ok(None)
}

/// The operand of the option at argv[i], and how many tokens the option used.
///
/// An attached value ("-wp-prop=P") is its own operand. A separate one must
/// exist and must not be an option itself, or the vector is ambiguous.
fn take_operand<'a>(
    argv: &'a [String],
    i: usize,
    count: usize,
    attached: Option<&'a str>,
) -> Result<(&'a str, usize), InterpretError> {
    if count == 0 {
        return Ok(("", 1));
    }
    if let Some(value) = attached {
        return Ok((value, 1));
    }
    match argv.get(i + 1) {
        Some(next) if !next.starts_with('-') => Ok((next.as_str(), 2)),
        Some(next) => Err(InterpretError(format!(
            "{} is followed by {next:?}, which is an option, not its operand",
            argv[i]
        ))),
        None => Err(InterpretError(format!("{} has no operand", argv[i]))),
    }
}

/// The preprocessor argument at argv[i] and the tokens it took: one for the
/// attached form, two for the separate one.
fn cpp_value(argv: &[String], i: usize) -> Result<(String, usize), InterpretError> {
    if let Some(value) = argv[i].strip_prefix("-cpp-extra-args=") {
        return Ok((value.to_string(), 1));
    }
    argv.get(i + 1)
        .map(|value| (value.clone(), 2))
        .ok_or_else(|| InterpretError(format!("{CPP_OPTION} has no operand")))
}

/// The pieces of one preprocessor argument. Include directories and defines
/// are settings; anything else, including a quoted piece, is Unsupported.
fn cpp_pieces(value: &str, root: &str, settings: &mut RunSettings) -> Vec<Span> {
    let pieces: Vec<&str> = value.split_whitespace().collect();
    let mut spans = Vec::new();
    let mut k = 0;
    while k < pieces.len() {
        let piece = pieces[k];
        let (tokens, applied) = match piece {
            _ if piece.contains(['"', '\'']) => (vec![piece], false),
            "-I" | "-D" if k + 1 < pieces.len() && !pieces[k + 1].contains(['"', '\'']) => {
                (vec![piece, pieces[k + 1]], true)
            }
            _ if piece.len() > 2 && (piece.starts_with("-I") || piece.starts_with("-D")) => (vec![piece], true),
            _ => (vec![piece], false),
        };
        let kind = if applied {
            let (flag, rest) = if tokens.len() == 2 { (tokens[0], tokens[1]) } else { piece.split_at(2) };
            if flag == "-I" {
                settings.include_paths.push(resolve_path(root, rest));
            } else {
                settings.defines.push(rest.to_string());
            }
            SpanKind::Applied
        } else {
            SpanKind::Unsupported(format!("{piece:?} in {CPP_OPTION} is not an include directory or a define"))
        };
        k += tokens.len();
        spans.push(Span { tokens: tokens.into_iter().map(String::from).collect(), kind });
    }
    spans
}

/// This server sets both unsigned checks from one switch, so a vector that
/// states only one of them asks for something it cannot do.
fn unsigned_pair(settings: &RunSettings, spans: &mut [Ranged]) {
    if settings.warn_unsigned_overflow == settings.warn_unsigned_downcast {
        return;
    }
    let lone = if settings.warn_unsigned_overflow { "-warn-unsigned-overflow" } else { "-warn-unsigned-downcast" };
    for (_, span) in spans.iter_mut().filter(|(_, s)| s.tokens == [lone]) {
        span.kind = SpanKind::Unreproduced("the server turns both unsigned checks on or off together".to_string());
    }
}

/// The smoke probe runs without a property filter, because every filter form
/// removes WP's synthetic smoke goals and would switch the probe off. So on a
/// smoke run a -wp-prop is not applied, and only a recipe that lists it with a
/// measurement keeps its evidence.
fn smoke_ignores_prop(settings: &RunSettings, spans: &mut [Ranged]) {
    if !settings.smoke {
        return;
    }
    for (_, span) in spans.iter_mut() {
        let is_prop = span.tokens.first().is_some_and(|t| t == "-wp-prop" || t.starts_with("-wp-prop="));
        if is_prop {
            span.kind = SpanKind::Unreproduced("the smoke probe runs without a property filter".to_string());
        }
    }
}

/// Mark the tokens each inert omission names, refusing an omission that names
/// anything this server applies, or a token inside a preprocessor argument.
fn mark_inert(
    spans: &mut [Ranged],
    argv: &[String],
    inert: &[InertOmission],
) -> Result<(), InterpretError> {
    for omission in inert {
        let (start, end) = omission_spans(argv, std::slice::from_ref(omission))
            .map_err(InterpretError)?[0];
        let mut covered = 0;
        for (range, span) in spans.iter_mut() {
            let Some((a, b)) = *range else { continue };
            if a >= end || b <= start {
                continue;
            }
            if !matches!(span.kind, SpanKind::Unreproduced(_)) {
                return Err(InterpretError(format!(
                    "inert omission {:?} names {:?}, which this server applies",
                    omission.tokens, span.tokens
                )));
            }
            span.kind = SpanKind::Inert(omission.measured.clone());
            covered += b - a;
        }
        if covered != end - start {
            return Err(InterpretError(format!(
                "inert omission {:?} names tokens inside a preprocessor argument, which cannot be inert",
                omission.tokens
            )));
        }
    }
    Ok(())
}

/// Read the vector left to right, each option consuming exactly its arity.
///
/// Fallible: an option missing its operand, an operand that is itself an
/// option, a repeated single-valued option whose later value differs, or an
/// inert omission that names something this server applies are errors naming
/// the token. A source file is a bare token ending in .c that no option
/// consumed, so an operand is never read as one. The concatenation of the
/// returned spans' tokens is normalize_argv of the input.
pub fn interpret(
    argv: &[String],
    root: &str,
    inert: &[InertOmission],
) -> Result<Interpreted, InterpretError> {
    omission_spans(argv, inert).map_err(InterpretError)?;
    let mut settings = RunSettings::default();
    let mut spans: Vec<Ranged> = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let token = argv[i].as_str();
        if token == CPP_OPTION || token.starts_with("-cpp-extra-args=") {
            let (value, taken) = cpp_value(argv, i)?;
            let lead = if taken == 1 { "-cpp-extra-args=" } else { CPP_OPTION };
            spans.push((None, Span { tokens: vec![lead.to_string()], kind: SpanKind::Applied }));
            spans.extend(cpp_pieces(&value, root, &mut settings).into_iter().map(|s| (None, s)));
            i += taken;
            continue;
        }
        let (name, attached) = match token.split_once('=') {
            Some((name, value)) if token.starts_with('-') && arity(name) == Some(1) => (name, Some(value)),
            _ => (token, None),
        };
        let (kind, used) = match arity(name) {
            Some(count) => {
                let (operand, used) = take_operand(argv, i, count, attached)?;
                let kind = match apply_option(&mut settings, name, operand)? {
                    None => SpanKind::Applied,
                    Some(why) => SpanKind::Unreproduced(why.to_string()),
                };
                (kind, used)
            }
            None if token.starts_with('-') => {
                (SpanKind::Unreproduced("no setting on the socket route".to_string()), 1)
            }
            None if token.ends_with(".c") => {
                settings.files.push(resolve_path(root, token));
                (SpanKind::Applied, 1)
            }
            None => (
                SpanKind::Unreproduced(format!(
                    "{token:?} is neither an option, an operand of a known option, nor a source file"
                )),
                1,
            ),
        };
        spans.push((Some((i, i + used)), Span { tokens: argv[i..i + used].to_vec(), kind }));
        i += used;
    }
    unsigned_pair(&settings, &mut spans);
    smoke_ignores_prop(&settings, &mut spans);
    mark_inert(&mut spans, argv, inert)?;
    Ok(Interpreted { settings, spans: spans.into_iter().map(|(_, s)| s).collect() })
}

/// What a run was seen to do, as numbers. Built by the executor from the goals
/// and the probe, never from the recipe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Observed {
    /// The result line was seen, the drain finished, and nothing cancelled it.
    pub complete: bool,
    pub goals: usize,
    pub valid: usize,

    /// The smoke probe's failed goals, or None when it did not run, printed no
    /// summary, or could not be read.
    pub smoke_failed: Option<usize>,

    /// The probe's classified unreachable-code count, reported beside the
    /// compared value and not compared: it leaves out vacuous-contract
    /// failures.
    pub smoke_unreachable_classified: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectationFailure {
    pub code: &'static str,
    pub message: String,
}

pub const RECIPE_GOALS_UNPROVED: &str = "RECIPE_GOALS_UNPROVED";
pub const RECIPE_GOALS_BELOW_FLOOR: &str = "RECIPE_GOALS_BELOW_FLOOR";
pub const RECIPE_SMOKE_INCOMPLETE: &str = "RECIPE_SMOKE_INCOMPLETE";
pub const RECIPE_UNREACHABLE_MISMATCH: &str = "RECIPE_UNREACHABLE_MISMATCH";
pub const RECIPE_UNREACHABLE_UNMEASURED: &str = "RECIPE_UNREACHABLE_UNMEASURED";

/// What the native gate requires, judged against what was observed.
///
/// A proof run carries an implicit expectation the recipe need not state:
/// every goal valid, because the native gate fails otherwise. An incomplete
/// run is never a pass, whatever its counts say. A smoke run is judged on the
/// probe's failed count only when the recipe declares one, and an expected
/// zero needs a real observation of zero.
pub fn check_expectations(expect: &RecipeExpect, smoke: bool, o: &Observed) -> Vec<ExpectationFailure> {
    let mut failures = Vec::new();
    if !smoke {
        if !o.complete || o.valid != o.goals {
            failures.push(ExpectationFailure {
                code: RECIPE_GOALS_UNPROVED,
                message: format!(
                    "{} of {} goals valid{}",
                    o.valid,
                    o.goals,
                    if o.complete { "" } else { ", and the run did not complete" }
                ),
            });
        }
        if let Some(floor) = expect.min_goals.filter(|&floor| (o.goals as u64) < u64::from(floor)) {
            failures.push(ExpectationFailure {
                code: RECIPE_GOALS_BELOW_FLOOR,
                message: format!("{} goals generated, the recipe requires at least {floor}", o.goals),
            });
        }
        return failures;
    }
    if !o.complete {
        failures.push(ExpectationFailure {
            code: RECIPE_SMOKE_INCOMPLETE,
            message: "the smoke probe did not complete".to_string(),
        });
    } else if let Some(expected) = expect.unreachable {
        match o.smoke_failed {
            None => failures.push(ExpectationFailure {
                code: RECIPE_UNREACHABLE_UNMEASURED,
                message: format!("the recipe expects {expected} unreachable statements and the probe measured none"),
            }),
            Some(seen) if seen as u64 != u64::from(expected) => failures.push(ExpectationFailure {
                code: RECIPE_UNREACHABLE_MISMATCH,
                message: format!("the probe counts {seen} failed smoke goals, the recipe expects {expected}"),
            }),
            Some(_) => {}
        }
    }
    failures
}

/// The digest of a vector: sha256 over its JSON array, so two vectors agree
/// exactly when every token does.
pub fn argv_digest(argv: &[String]) -> String {
    crate::state::sha256_hex(json!(argv).to_string().as_bytes())
}

/// What names a recipe run, known before it executes and so safe to hash into
/// the receipt: the digests are of the vector as written and as executed.
pub fn recipe_identity(
    profile: &str,
    run: &str,
    argv: &[String],
    executed: &[String],
    deviations: &[Deviation],
    inert: &[crate::state::InertOmission],
) -> Value {
    json!({
        "profile": profile,
        "run": run,
        "argv_digest": argv_digest(argv),
        "executed_argv_digest": argv_digest(executed),
        "deviations": deviations,
        "inert_omissions": inert,
    })
}

/// Whether the vector was applied as written, excusing only what a recipe
/// lists with a measurement: no unreproduced or unsupported span, no deviation.
pub fn reproduced(interpreted: &Interpreted, deviations: &[Deviation]) -> bool {
    deviations.is_empty() && interpreted.unreproduced().is_empty()
}

/// The result's recipe block: the identity, what was and was not applied, what
/// was observed and the verdict. Evidence needs the run to have executed, the
/// vector to be reproduced (modulo listed inert omissions) and the gate to
/// hold. "reproduced" and "gate" are reported apart so a failing gate on a
/// faithful run reads differently from a passing gate on an unfaithful one.
pub fn recipe_result(
    identity: &Value,
    interpreted: &Interpreted,
    deviations: &[Deviation],
    expect: &RecipeExpect,
    observed: Option<&Observed>,
    failures: &[ExpectationFailure],
    defaults_applied: Value,
) -> Value {
    let executed = observed.is_some();
    let reproduced = reproduced(interpreted, deviations);
    let gate = executed && failures.is_empty();
    let spans: Vec<Value> = interpreted
        .spans
        .iter()
        .map(|span| {
            let (kind, note) = match &span.kind {
                SpanKind::Applied => ("applied", None),
                SpanKind::Unreproduced(why) => ("unreproduced", Some(why)),
                SpanKind::Unsupported(why) => ("unsupported", Some(why)),
                SpanKind::Inert(measured) => ("inert", Some(measured)),
            };
            json!({"tokens": span.tokens, "kind": kind, "note": note})
        })
        .collect();
    let mut result = identity.clone();
    result["spans"] = json!(spans);
    result["unreproduced_options"] =
        json!(interpreted.unreproduced().iter().map(|s| s.tokens.clone()).collect::<Vec<_>>());
    result["defaults_applied"] = defaults_applied;
    result["expected"] = json!({
        "min_goals": expect.min_goals,
        "unreachable": expect.unreachable,
        "declared": expect.min_goals.is_some() || expect.unreachable.is_some(),
    });
    result["executed"] = json!(executed);
    result["observed"] = match observed {
        Some(o) => json!({
            "complete": o.complete,
            "goals": o.goals,
            "valid": o.valid,
            "smoke_failed": o.smoke_failed,
            "smoke_unreachable_classified": o.smoke_unreachable_classified,
        }),
        None => Value::Null,
    };
    result["verdict"] = json!({
        "reproduced": reproduced,
        "gate": gate,
        "failures": failures.iter().map(|f| json!({"code": f.code, "message": f.message})).collect::<Vec<_>>(),
    });
    result["evidence"] = json!(executed && reproduced && gate);
    result
}
