//! Reading a native Frama-C argument vector as the settings this server can
//! apply, and saying exactly which tokens it cannot.
//!
//! Pure: no I/O, no locks, no process. The interpreter exists so a recipe's
//! vector stays the one description of a run. Every token ends up in exactly
//! one span, so what was applied and what was not can be read off the result
//! rather than inferred from a settings object that might have dropped
//! something quietly.

use crate::state::{omission_spans, InertOmission};

/// What became of one stretch of the vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpanKind {
    /// Turned into a setting.
    Applied,

    /// Turned into a setting that a later occurrence replaced. Only the prover
    /// list is last-wins, and sched-smoke repeats it.
    Superseded,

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
    /// The spans this server did not apply and no measurement excuses.
    pub fn unreproduced(&self) -> Vec<&Span> {
        self.spans
            .iter()
            .filter(|s| matches!(s.kind, SpanKind::Unreproduced(_) | SpanKind::Unsupported(_)))
            .collect()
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
        "-wp" | "-wp-rte" | "-wp-smoke-tests" | "-wp-no-smoke-dead-call"
        | "-warn-unsigned-overflow" | "-warn-unsigned-downcast" | "-warn-invalid-pointer"
        | "-no-warn-unaligned-pointer" => Some(0),
        "-machdep" | "-wp-prover" | "-wp-timeout" | "-wp-model" | "-wp-prop" | "-wp-fct"
        | "-inline-calls" | "-wp-warn-key" => Some(1),
        _ => None,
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
        "-wp" => {}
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
        // Last wins, as Frama-C reads it; supersede_provers marks the earlier
        // spans afterwards.
        "-wp-prover" => settings.provers = split_list(operand),
        "-wp-prop" => {
            settings.prop = Some(match settings.prop.take() {
                Some(old) => format!("{old},{operand}"),
                None => operand.to_string(),
            });
        }
        "-wp-fct" => settings.functions.extend(split_list(operand)),
        "-inline-calls" => settings.inline_calls.extend(split_list(operand)),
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
            "-I" | "-D" if k + 1 < pieces.len() => (vec![piece, pieces[k + 1]], true),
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

/// Every -wp-prover span but the last is replaced by it.
fn supersede_provers(spans: &mut [Ranged]) {
    let provers: Vec<usize> = spans
        .iter()
        .enumerate()
        .filter(|(_, (_, s))| s.tokens.first().is_some_and(|t| t == "-wp-prover" || t.starts_with("-wp-prover=")))
        .map(|(n, _)| n)
        .collect();
    for &n in provers.iter().take(provers.len().saturating_sub(1)) {
        spans[n].1.kind = SpanKind::Superseded;
    }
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
    supersede_provers(&mut spans);
    unsigned_pair(&settings, &mut spans);
    mark_inert(&mut spans, argv, inert)?;
    Ok(Interpreted { settings, spans: spans.into_iter().map(|(_, s)| s).collect() })
}
