# Proof recipes: detailed design

Stage: refinement (docs/workflow.md section 2.3). Status: IMPLEMENTED through
step 5, with the departures listed at the end of section 4.2. Implements
docs/design/proof-recipes/architecture.md (as amended, decisions 9 to 12)
without changing its modules, interfaces or core process.

## 1. Reuse points in the existing code

The design adds one translation step and reuses the proving path after it.

| Existing item | Where | How it is reused |
|---|---|---|
| `parse_verification_profiles` | `src/state.rs:497` | Its trimming and refusals are copied into the recipe parser, not shared |
| `SessionState.verification_profiles` | `src/state.rs:615` | Untouched; a second map `recipe_profiles` sits beside it |
| `ProjectLoadOptions` | `src/mcp/server.rs:2668` | Gains `inline_calls`, appended last |
| `project_cli_args`, `cpp_extra_args` | `src/mcp/server.rs:2015`, `:1717` | Main spawn emits `-inline-calls`; every other consumer decided in section 4 |
| `ensure_main_spawned` | `src/mcp/server.rs:4437` | Respawns when options differ; a recipe run also forces it |
| `reload_project` | `src/mcp/project.rs:586` | Its load body is extracted lock-free (step 0) |
| `run_wp` | `src/mcp/analysis.rs:4390` | Its body below the lock is extracted as `run_wp_locked` (step 0) and reused by the recipe path |
| `goals_owned_by`, `goal_floor_shortfall` | `src/mcp/analysis.rs:1740` | The scoped goal count for the floor |
| `run_wp_smoke_probe` | `src/mcp/wpcli.rs:1223` | `dead_call` field exists (299c803); a recipe smoke run calls it |
| `unsigned_rte_args` | `src/mcp/server.rs:2743` | Unchanged; pairs the two unsigned switches |

Not reused, on purpose: `apply_verify_profile`. Its gate demands model,
provers, timeout, functions, rte and nostdinc, which the smoke vectors lack,
and it merges caller overrides. The recipe path fills `RunWpParams` itself and
refuses anything it did not fill (section 4).

## 2. M1 recipe parser (`src/state.rs`)

```
pub struct RecipeProfile { pub root: String, pub runs: Vec<RecipeRun>,
                           pub build_gates: Vec<String> }
pub struct RecipeRun { pub name: String, pub argv: Vec<String>,
                       pub expect: RecipeExpect,
                       pub deviations: Vec<Deviation>,
                       pub inert_omissions: Vec<InertOmission> }
pub struct RecipeExpect { pub min_goals: Option<u32>,
                          pub unreachable: Option<u32> }
pub struct ParsedProfiles { pub legacy: BTreeMap<String, VerificationProfile>,
                            pub recipe: BTreeMap<String, RecipeProfile> }
pub fn parse_profile_registry(&Value) -> Result<ParsedProfiles, String>
```

`SessionState` gains `recipe_profiles: BTreeMap<String, RecipeProfile>`,
replaced together with `verification_profiles` under the one write guard in
`resolve_verify_profile`, after the whole parse succeeded (a parse error
replaces neither map). A body with a `runs` key is a recipe profile; any other
body is parsed as today. `unknown_verify_profile` and `verify_profile_named`
learn one thing: a name found only in `recipe_profiles` is refused with "this
name is a recipe profile; use run_wp with run".

Schema (every object level is `deny_unknown_fields`):

- `RecipeProfile`: keys `root`, `runs`, `build_gates`. `root` required.
  `build_gates` defaults to empty and is trimmed with blanks refused, as the
  legacy field is. `runs` must be non-empty.
- `RecipeRun`: keys `name`, `argv`, `expect`, `deviations`, `inert_omissions`.
  `name` trimmed, non-blank, unique within the profile. `argv` non-empty, no
  token containing `$(`. Omitted `expect`, `deviations`, `inert_omissions`
  default to empty, and the result then says "no expectation declared".
- `RecipeExpect`: `min_goals` and `unreachable`; `min_goals == 0` is refused,
  as for legacy profiles.
- A run whose argv names no source file is refused (it would fall back to the
  files the session happens to have loaded).

Deviations and inert omissions are checked at registration, against whole
options:

- `Deviation { replace: Vec<String>, with: Vec<String>, reason: String }` and
  `InertOmission { tokens: Vec<String>, measured: String }`. `reason` and
  `measured` are non-blank.
- `replace` and `tokens` must match one contiguous token sequence of argv that
  starts and ends on an option boundary (a token starting with `-`, or the
  operand of the option before it), exactly once. Entries must not overlap.
- Deviations apply first, in listed order, to the vector; omissions are
  matched against the deviated vector. The `with` tokens must pass the
  interpreter too, so a deviation cannot introduce a token the interpreter
  rejects.
- A deviation whose `with` equals its `replace` is refused (a no-op), so
  `executed_argv_digest != argv_digest` holds exactly when a deviation changed
  something.

Error handling: every refusal is `invalid_params` naming
`profile "T", run "R"` and the key; nothing is registered on any failure.

## 3. M2 argument interpreter (new `src/mcp/recipe.rs`, pure)

```
pub struct Span { pub tokens: Vec<String>, pub kind: SpanKind }  // ordered
pub enum SpanKind { Applied, Unreproduced(String), Inert(String), Unsupported(String) }
pub struct Interpreted { pub settings: RunSettings, pub spans: Vec<Span> }
pub struct RunSettings {
    pub wp: bool,
    pub files: Vec<String>, pub include_paths: Vec<String>,
    pub defines: Vec<String>, pub machdep: Option<String>,
    pub inline_calls: Vec<String>,
    pub rte: bool, pub warn_unsigned_overflow: bool,
    pub warn_unsigned_downcast: bool, pub warn_invalid_pointer: bool,
    pub model: Option<String>, pub provers: Vec<String>,
    pub timeout: Option<u32>, pub prop: Option<String>,
    pub functions: Vec<String>,
    pub smoke: bool, pub smoke_dead_call: bool,
}
pub fn interpret(argv: &[String], root: &str, inert: &[InertOmission])
    -> Result<Interpreted, InterpretError>
```

`interpret` is fallible: a known option with a missing operand, a repeated
single-valued option with a different value, or an operand that is itself an option, is an
`InterpretError` naming the token. A single left-to-right pass; each option
consumes exactly its arity, so an operand is never read as a source file.

| Option (arity) | Effect |
|---|---|
| `-machdep X` (1) | machdep |
| `-wp` / `-no-wp` (0) | explicitly enables or disables WP; a function or property selection also activates WP |
| `-wp-rte` (0) | rte = true |
| `-wp-prover L` (1) | append the comma-separated provers from each occurrence |
| `-wp-timeout N` (1) | timeout; absent means None |
| `-wp-model M` (1) | model |
| `-wp-prop=P`, `-wp-prop P` | prop |
| `-wp-fct L` (1) | functions, appended per occurrence |
| `-wp-smoke-tests` (0) | smoke = true |
| `-wp-no-smoke-dead-call` (0) | smoke_dead_call = false |
| `-inline-calls L` (1) | inline_calls |
| `-cpp-extra-args=S` | S split on whitespace into sub-spans: `-I d`/`-Id` to include_paths, `-DX` to defines; a piece carrying a quote, `-include`, `-std` and anything else is Unsupported (no shell-style quoting is read) |
| `-warn-unsigned-overflow` / `-warn-unsigned-downcast` | each its own setting; the server sets both from one switch, so exactly one of them present is Unreproduced |
| `-warn-invalid-pointer` (0) | warn_invalid_pointer |
| `-no-warn-unaligned-pointer` (0) | Unreproduced, or Inert when listed |
| `-wp-warn-key K=V` (1) | Unreproduced, or Inert when listed (two-token row) |
| a bare token ending `.c` in operand position of no option | files |
| any other token | Unreproduced, "no setting on the socket route" |

Defaults when absent are settings, not omissions (architecture decision 7):
unsigned and pointer switches false, `smoke_dead_call` true, `timeout` None.
A proof run with no `-wp-timeout` takes Frama-C's own WP default, which
`frama-c -wp-help` on 33.0 states as 2 seconds (confirmed at step 4) and which a
freshly spawned main instance uses. A smoke recipe also inherits the native
timeout. Both record the default under `defaults_applied`.

A `-wp-prop` token on a smoke run is Inert only when the run lists it with its
measurement (architecture decision 12); otherwise it is Unreproduced.

Postcondition (conservation, unit property): the concatenation of all spans'
tokens, in order, equals `normalize_argv(argv)`: the original with each
`-cpp-extra-args` value split on whitespace. The attached form becomes the
token `-cpp-extra-args=` followed by the pieces; the separate form keeps its
option token and is followed by the pieces. Also implemented: attached values
for any one-operand option (`-wp-timeout=7`); a repeated single-valued option
with a different value is an error; an inert omission naming an applied option,
or tokens inside a preprocessor argument, is an error; the separate
`-wp-prop X` form with an operand starting with a dash is an error (the `=`
form carries it). Each `-wp-prover` occurrence contributes to one accumulated list. No token is
dropped, reordered or duplicated. Pure: no I/O, no locks.

Paths: relative paths resolve against `root`; absolute paths pass through
unchanged; `..` is not normalized. The same spelling is used for the load, the
profile comparison and the receipt.

## 4. M3 run executor

New field on `RunWpParams`: `run: Option<String>`, declared on the struct,
which is `deny_unknown_fields`. There is no `smoke_dead_call` carrier on it: the
struct derives Default, so a bool that must default to true cannot be one, and
the only caller that needs false is `run_recipe_smoke`, which calls
`run_wp_smoke_probe` directly with `dead_call` (already a parameter of
`SmokeProbeRequest`).

### 4.1 Locking and structure (step 0 makes this possible)

`run_wp` takes `main_wp_lock` at `analysis.rs:4406` and `reload_project`
takes it again, so a recipe cannot call the tool method. Two pure refactors
come first, covered by the existing tests:

- `load_project_locked(guards, files, options, force)`: the body of
  `reload_project` after it takes its locks (WP, then EVA, in the existing
  order). `reload_project` becomes lock acquisition plus one call. `force`
  poisons the live process so `ensure_main_spawned` respawns even when the
  options match.
- `run_wp_locked(params, guards)`: the body of `run_wp` below its lock. `run_wp`
  becomes lock acquisition, the legacy profile application, and one call. This
  also takes `run_wp` from 298 lines to well under the ceiling, buying the
  headroom the new branch needs.

### 4.2 The recipe path

```
// recipe_run.rs (new impl block on FramaCMcpServer)
pub(super) async fn run_recipe(&self, params: RunWpParams)
    -> Result<CallToolResult, McpError>
```

`run_wp` dispatches to it after the three calls it answers without a main run
(a sandbox target, a sandbox target with a verify_profile, and a cancel) and
before it applies a profile or takes any lock: `if params.run.is_some() {
return self.run_recipe(params).await; }`. A recipe request therefore does not
bypass the sandbox refusal or the cancel, and the recipe path owns its own lock
sequence. The pair verify_profile and run names a native
command; a verify_profile that names a recipe without run is refused with a
message saying so.

1. Pre-load validation (no state changes; refusal on any failure):
   look up the profile in `recipe_profiles` and the run by name; refuse a
   caller parameter other than `verify_profile`, `run` and `functions` equal to
   the vector's `-wp-fct` list (model, prover, provers, timeout, prop,
   retry_unproved, steps, par, cache, smoke, drain limits are refused, because
   the vector already says each); apply deviations; `interpret`; compute the
   `Interpreted` summary and the pre-run evidence predicate.
2. Take the locks in the existing order. Call `load_project_locked` with the
   options built from the settings (include paths, defines, machdep, rte,
   unsigned/pointer from the flags, `inline_calls`) and `force = true`. A
   failure here is a post-load failure: reported with `executed = false` and
   the reason; a half-loaded project is left poisoned, which the next call
   already handles.
3. Proof run (settings.smoke == false): fill `RunWpParams` (functions, model,
   provers, timeout, prop) and call `run_wp_locked`, which schedules through
   `execStartRecipeProofs`. The legacy `AppliedProfile` is not used: the floor
   is evaluated in M4 on the whole recipe receipt plus the CFG obligation
   counts the plug-in reports before Frama-C 33.
4. Smoke run (settings.smoke == true): `run_recipe_smoke` prints the session AST
   through the helper the check path uses, builds the probe's run value from
   the settings (provers, timeout or the default), and calls
   `run_wp_smoke_probe` with `dead_call = settings.smoke_dead_call`. No proof
   pass, no guards inherited from one.
5. Observe, check expectations (M4), build the result (M5), release the locks.

Departures from the text above, made while implementing (none changes a module
boundary or the core process):

- No `force` parameter on `load_project_locked`. The executor poisons the live
  main process under the locks it already holds, which makes
  `ensure_main_spawned` respawn, so the signature stays as step 0 left it.
- `run_wp_value_locked` returns the response before it is wrapped for the
  wire, and `run_wp_locked` wraps it, so the executor adds its block without
  printing and re-reading the whole WP document.
- The recipe identity reaches the receipt through an internal, skipped
  `RunWpParams.recipe_identity`, copied into the response before the receipt is
  built; the observed numbers and the verdict stay beside the receipt.
- A proof recipe schedules goals through WP's batch selector via
  `execStartRecipeProofs`. It uses the vector's function and property filters,
  RTE switch, and native prover list. The plug-in restores the previous RTE
  and prover parameters when the request ends.
- Recipes leave the prover and the cache to WP where the vector is silent. The
  prover default is recorded as `"native"` because Frama-C can choose a
  fallback when Alt-Ergo is unavailable. The timeout (2 seconds) and the model
  (Typed) are the executor's explicit statement of WP's documented defaults,
  and the result lists them under defaults_applied. A smoke recipe lets Frama-C resolve that default by omitting
  `-wp-prover` from the probe command.
- The goal count comes from the whole receipt. In Frama-C 32.1 the receipt
  also records `reported.recipe_cfg_counts` for the CFG obligations that WP
  counts in batch mode outside the socket goal table. A fresh process holds
  only the goals generated by the recipe's selection.
- A recipe receipt is refused by `store_function_conclusion` (section 6).

### 4.3 `inline_calls` consumers

`ProjectLoadOptions.inline_calls` is `Vec<String>`, last field, skipped when
empty. The seven exhaustive readers (`cpp_extra_args`, `project_cli_args`,
`server.rs:2795`, `eacsl.rs:124`, `project.rs:1808`,
`analysis.rs:1107` printed_source_options, `analysis.rs:1810`
profile_matches_loaded_project) are updated, and all struct literals. Decision
per consumer:

- main spawn (`project_cli_args` through `ensure_main_spawned`): emits
  `-inline-calls`, comma-joined;
- `printed_source_options` and so every printed-AST probe (smoke, memory model,
  counter-examples): `inline_calls` cleared, because the printed AST no longer
  contains the inlined function and Frama-C aborts on a missing name;
- isolated CLI routes over files on disk (retry attempts, `run_wp_print`):
  keep it, they re-read the original sources and would otherwise prove a
  different program than the session;
- `profile_matches_loaded_project`: a legacy profile cannot declare inlining,
  so a load with a non-empty list never matches one (recipes carry their own
  evidence); E-ACSL ignores it; `validate_project_options` holds each name to
  an identifier, because the list becomes one comma-joined argument.

## 5. M4 expectation check

```
pub struct Observed {
    pub complete: bool,           // result line seen, drain finished, not cancelled
    pub goals: usize, pub valid: usize,
    pub smoke_failed: Option<usize>,          // the probe's total minus passed
    pub smoke_unreachable_classified: Option<usize>,
}
pub fn check_expectations(expect: &RecipeExpect, smoke: bool, o: &Observed)
    -> Vec<ExpectationFailure>
// reproduced and gate are fields of the result recipe_result assembles
```

- Proof run: `!o.complete` or `o.valid != o.goals` gives `RECIPE_GOALS_UNPROVED`;
  `o.goals < min_goals` gives `RECIPE_GOALS_BELOW_FLOOR`.
- Smoke run: `!o.complete` (the probe did not run to the end) gives
  `RECIPE_SMOKE_INCOMPLETE`; `smoke_failed == None` (no summary, cannot
  classify) gives `RECIPE_UNREACHABLE_UNMEASURED`; otherwise a mismatch with
  `expect.unreachable` gives `RECIPE_UNREACHABLE_MISMATCH`. The classified
  count is reported beside it. An expected zero needs `Some(0)`.
- `gate` is true when the run executed and `failures` is empty, so a failed
  load is never a passing gate. `reproduced` is true when no span is
  Unreproduced or Unsupported and no deviation applied.

Whether the probe's failed list equals the native five on sched-smoke is
measured at step 2, before the check is trusted.

## 6. M5 result and receipt

```
result.recipe = { profile, run, argv_digest, executed_argv_digest,
  spans: [...], inert_omissions, deviations, defaults_applied,
  expected, observed, verdict: { reproduced, gate, failures },
  evidence: executed && reproduced_modulo_inert && gate }
```

`reproduced_modulo_inert`: no Unreproduced or Unsupported span and no
deviation (Inert spans do not count). The result lists each inert omission
with its `measured` text.

Receipt: `inline_calls` is serialized last and only when non-empty, so existing
digests are unchanged (pinned by a unit test over a stored legacy receipt). The
run name, both digests, deviations, inert omissions and the verdict go into the
receipt's `reported` section before hashing. `conclusions.rs` and `coverage.rs`
compare `project_load` only, so a recipe run does not disturb them. A
conclusion stored from a recipe run is refused for now, with a message; it has
no legacy profile to compare against.

## 7. Choices, decided

1. Entry point `run_wp {verify_profile, run}` for the pilot; `check` refuses a
   recipe name. (Architecture decision 9.)
2. Inlining through the internal load request only. (Decision 10.)
3. Smoke through its own helper, probe only. (This section 4.2.)
4. Paths resolve against `root`, absolute pass through, no `..` normalization.
5. Side registry, not an enum. (Decision 11.)

Left to measure rather than decide: the WP default timeout (step 4), the
probe's failed count on sched-smoke (step 2), and the cost of forcing a respawn
per run (step 5, recorded in the test report).

## 8. Implementation order

Each step is one commit with its tests; the full gates run after steps 0, 1 and
5. A failed gate stops the sequence.

0. Pure refactors: `load_project_locked`, `run_wp_locked`. No behavior change;
   the existing suites are the test. Also confirms `run_wp` and `reload_project`
   stay under the length ceiling.
1. `inline_calls` in `ProjectLoadOptions` and its consumers (section 4.3).
   Tests: legacy receipt digest unchanged; the spawn gets the option; a
   printed-AST command does not; changing or clearing the list respawns.
2. Measurement only (done): the probe's failed count on sched-smoke is 6
   goals against the gate's 5 warning lines; no code. The carrier on
   `RunWpParams` is dropped (section 4) and `run_recipe_smoke` moves to step 5,
   because nothing can call it before the executor exists.
3. Parser, side registry and their refusals (section 2).
4. Interpreter (section 3) with its unit tests; confirm the WP default timeout.
5. Executor, M4 and M5 together, so evidence gating ships complete; the dispatch
   in `run_wp`.
6. Docs (README parameter, playbook), then the six-run replay through the recipe
   path against the native numbers, reported side by side. That includes channel
   handoff 77 of 77 and its smoke 1 failure, and sched-pop fresh and after an
   unfiltered pass.

Out of scope here and listed as deliverables of the pilot: a proposed ActoRT
patch (a target that prints the same JSON from the Makefile), not applied.

## 9. Tests

- Unit: every table row; conservation over spans; each registration refusal;
  deviation and omission matching and overlap; `check_expectations` including
  an incomplete run and an expected zero; legacy receipt bytes unchanged.
- Stdio: recipe sched-pop fresh and after an unfiltered pass, each asserted
  against the exact expected goal-id set (non-empty, 80 goals), not only
  against each other; the same vector with one unlisted unknown flag returns
  `evidence: false` while an otherwise identical control returns `true`; a run
  with a timeout returns `RECIPE_GOALS_UNPROVED`; a refused request leaves the
  loaded project unchanged; a model change between two recipe runs in one
  session (Bytes then Typed+cast) completes; a smoke run reports the probe's
  failed count and an expected zero without an observation is unmeasured.
- Replay (recorded in the test report): five of the six pilot runs. The scope
  check on sched-pop was not run.
