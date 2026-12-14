# Proof recipes: architecture

Stage: architecture (docs/workflow.md section 2.2). Status: CONFIRMED by the
user, amended after the design review (decisions 9 to 12; decision 12 was taken
after measurement). Follows docs/research/proof-recipes-research.md, whose
decisions this document takes as given. Implemented through step 5 (see
detailed-design.md for where the code departs from this text).

## 1. Goal and non-goals

Goal: a proof track is declared once, as data, as a list of runs. Each run is
the exact Frama-C argument vector the native gate executes, plus what the gate
expects of it. MCP executes the same runs on its socket, derives every setting
from the vector, and states in the result what it could not reproduce.

Non-goals: replacing ActoRT's Makefile gate (it stays the acceptance check);
the coverage report (step 3, a separate architecture); changing `../actort`
(a proposed patch only); making the isolated CLI route an evidence route.

## 2. Core process

```
recipes.json  --reload_project {verify_profiles}-->  registry (session)
                                                        |
  run_wp {verify_profile: T, run: R}  (check follows)   v
        |                                  RecipeRun (argv, expect)
        v                                               |
  ArgvInterpreter(argv) ---> RunSettings + unreproduced[]
        |                                               |
        v                                               v
  load (files, cpp, machdep, rte)  ->  prove (model, prop, fct, smoke, ...)
        |
        v
  result.recipe = {profile, run, argv_digest, unreproduced_options,
                   expected{min_goals, unreachable}, observed{...}}
        |
        v
  evidence for T/R  iff  executed, every goal valid (proof runs),
                    unreproduced_options == [], deviations == [] and
                    expectations met (observed, never assumed)
```

## 3. Data model

A profile that has `runs` is a recipe profile. It carries only `root`, `runs` and
`build_gates`; any other settings key beside `runs` is refused, because the
vector is the only description of a run and a second description can disagree
with it. A profile without `runs` is a legacy profile and behaves as today.

```
"sched-pop": {
  "root": "tools/frama-c",                 // cwd the argv is relative to
  "runs": [
    { "name": "pop",
      "argv": ["-machdep","gcc_x86_32","-no-warn-unaligned-pointer",
               "-wp","-wp-rte","-wp-prover","alt-ergo,z3","-wp-timeout","5",
               "-wp-model","Typed+cast","-wp-prop=-@terminates",
               "-cpp-extra-args=-I ../../include ... -DCONFIG_LAYERED_PRIO=0",
               "-wp-fct","_ac_sched_pop_prio_unlocked,ac_event_log",
               "sched-driver.c"],
      "expect": { "min_goals": 80 } },
    { "name": "smoke", "argv": [ ... "-wp-smoke-tests" ... ],
      "expect": { "unreachable": 5 } } ] }
```

A run may also carry `deviations`, the only place a recipe says MCP will run
something other than the native vector:

```
"deviations": [ { "replace": ["-wp-timeout","5"],
                  "with":    ["-wp-timeout","10"],
                  "reason":  "investigating a timeout, not the gate's value" } ]
```

Each entry replaces one contiguous token sequence of the vector, and must match
exactly once or the profile is refused. The interpreter runs on the deviated
vector; the result carries the deviations verbatim next to the original vector.

A run may also carry `inert_omissions`, for an option the socket route cannot
apply and that has been measured not to change the goal set:

```
"inert_omissions": [
  { "tokens": ["-no-warn-unaligned-pointer"],
    "measured": "sched-pop 80/80 natively with and without it" },
  { "tokens": ["-wp-warn-key","pedantic-assigns=inactive"],
    "measured": "sched-pop 80/80 either way; only 7 warnings differ" } ]
```

Each entry names the exact tokens left unapplied (a contiguous sequence of the
vector, matched exactly once like a deviation) and a non-empty `measured`
string saying what was compared. Unlike a deviation, the vector is not changed
and the run is still the native run as far as the goal set is concerned.

`expect.min_goals` is a floor, as in the existing profile field. `expect.
unreachable` is the exact number of smoke tests the run reports as failed, the
meant as the native gate's count of "Failed smoke-test" lines. The probe counts
failed goals, and the two differ where one position yields several goals
(sched-smoke: 6 goals, 5 lines), which the result then reports as a mismatch.
A run states
whichever applies; both absent is allowed and means no expectation was
declared, which the result says.

## 4. Modules

### M1 recipe parser (`state.rs`, beside `VerificationProfile`)

Function: parse and validate `runs`.
Requires: the profile value is an object; `runs` is a non-empty array of
objects with distinct non-empty `name`, a non-empty string-array `argv`, and an
optional `expect`.
Ensures: unknown keys are refused (as `deny_unknown_fields` does today);
`min_goals == 0` is refused; a profile with `runs` and any settings key is
refused naming the key; the result is a typed `RecipeRun` list.
Side effects: none.

### M2 argument interpreter (new file `src/mcp/recipe.rs`)

Function: `interpret(argv, root) -> Interpreted { settings, unreproduced }`.
Requires: argv is the exact vector (no Make variables left unexpanded; a token
containing `$(` is an error, not an option).
Ensures: every token of argv is either consumed into `settings` or listed in
`unreproduced` with the reason; `settings` plus `unreproduced` account for every
token (checked by a unit property: the multiset of tokens is conserved).
Invariants: unknown flags are never dropped; a flag is "reproduced" only when
the socket route has a measured way to apply it (section 6).
Side effects: none. Pure, so it is unit-testable without Frama-C.

`settings` holds: files, cpp arguments (`-I`, `-D`, include), machdep, rte and
unsigned/pointer options, model, provers, timeout, prop, fct list, smoke,
inline calls, warning policy.

### M3 run executor (`analysis.rs`, the profile path)

Function: execute run R of profile T.
Requires: T is a recipe profile; R names one of its runs; the session has no
conflicting load.
Ensures: the run is validated before anything is loaded (a refusal changes
no state), then the project is reloaded for this run, always, never reused
because its options happen to match (a model switch inside one process can
abort WP, and a matching option set does not show the AST or WP state is
fresh); the load and the proof use exactly `settings`; the caller's
proof-changing parameters (model, prover, timeout, prop, steps, par, cache,
retry) are refused, not merged; a run with a non-empty
`unreproduced` (after `inert_omissions` are removed from it), or with any
`deviations`, is still executed if asked (investigation), but its result is
marked `evidence: false` with both lists; `inert_omissions` never lower
evidence, and the result lists each with its `measured` text; `prop` supplied by the caller is still
refused, because the recipe declares the filter.
Side effects: loads the project and runs WP on the session's Frama-C. Each run
is executed against a project reloaded for that run, so run order cannot matter
(this is what the socket-selection fixes on this branch establish).

### M4 expectation check

Function: compare observed to expected.
Ensures:
- Every proof run carries an implicit expectation that every observed goal is
  valid, as the native gate requires `proved == total`. A timeout, a cancelled
  or partially drained run, or a missing result line is `RECIPE_GOALS_UNPROVED`,
  never evidence, whatever the floor says.
- `observed.goals < min_goals` yields `RECIPE_GOALS_BELOW_FLOOR`. The floor is
  evaluated on the same scoped goal count the legacy check uses, and a recipe
  returns it as a structured failure inside the result, not as the legacy
  refusal.
- `unreachable` is compared with the number of smoke goals the probe reports as
  failed. That is not always the gate's own unit: the gate counts "Failed
  smoke-test" warning lines, and WP prints one warning per source position, so
  two failed goals at one position give one line. Measured on sched-smoke: six
  failed goals (96 of 102 proved natively, 16 of 22 through the probe) and five
  warning lines natively, so the recipe's 5 and the probe's 6 disagree and the
  result reports `RECIPE_UNREACHABLE_MISMATCH` with both numbers. The warning
  count cannot stand in for it: a printed AST has lost the columns WP merges by
  (six warning lines by hand on the printed AST, 0 in the probe's captured
  text). Channel handoff agrees (one goal, one line). The
  classified `by_kind.unreachable_code` count is reported beside it and is not
  the compared value: it leaves out vacuous-contract failures. A probe that did
  not run, produced no summary, or could not classify gives
  `RECIPE_UNREACHABLE_UNMEASURED`, so an expected zero needs a real
  observation.
- Reproduction and gate verdict are reported separately: `reproduced` says the
  vector was applied as written; `gate` says the native predicate held.

### M5 result and receipt

`result.recipe` as in section 2. The load identity gains only `inline_calls`,
appended after the existing fields and serialised only when non-empty, so
existing receipt digests do not move (the rule already applied to
`rte_unsigned`). The argv digests are per run, and two runs can share one
load, so they do not belong in the load identity: they go in the receipt's
`reported` section, before hashing, with the run name, deviations, inert
omissions and the verdict. `executed_argv_digest` is the digest of the vector
the interpreter actually received.

## 5. Interfaces

Interface: recipe file -> MCP.
Input: JSON object keyed by target name (section 3), via the existing
`reload_project {verify_profiles}`.
Output: a registered profile set, or a refusal naming the profile and key.
The caller guarantees: argv is fully expanded and `root`-relative. MCP
guarantees: nothing in argv is silently ignored.

Interface: M2 -> M3.
`Interpreted` is the only thing M3 reads from argv. M3 never re-reads argv.

Interface: MCP -> ActoRT native gate (proposed, not implemented here).
ActoRT's owner produces the same JSON (a `print-verify-profiles` target) and
either generates its Makefile recipes from it or runs a driver over it. This
repository ships the pilot recipes as test data and a proposed patch.

## 6. Key decisions and rationale

1. **Vector as sole source.** Two descriptions of one run can disagree; one
   cannot. Cost: a flag table that will lag the Makefile, kept visible by
   `unreproduced_options`.
2. **Runs, not tracks.** ActoRT's tracks are 2 to 4 invocations with different
   flags and counts (research section 1).
3. **Recipe profiles refuse mixed settings.** Prevents the divergence in 1.
4. **Evidence is conditional.** `unreproduced_options` empty and expectations
   met, or the result is exploratory. Native stays the acceptance check.
5. **No new route.** The isolated CLI route is untouched; it is not evidence.
6. **Deviations are declared, never silent (decided; premise corrected).** The
   user chose to declare a prover limit as an explicit deviation. The premise
   was wrong: the socket does support several provers, through the singular
   `prover: "alt-ergo,z3"` (the plural `provers` list is what takes the isolated
   route), so the pilot recipes need no prover deviation. The `deviations`
   mechanism stays, because the principle holds for any option MCP cannot
   reproduce: the recipe states the difference, the result shows it, and the run
   is exploratory. Nothing is substituted silently.
7. **Absent flags are settings too (measured).** This server's defaults differ
   from Frama-C's: with RTE on it enables unsigned-wraparound and narrowing
   checks, which Frama-C leaves off. The native vector does not name them, and
   the same scheduler-pop run gave 87 goals (3 timeouts) with the default and 80
   (all valid), matching the native gate, with `rte_unsigned: false`. So the
   interpreter derives every MCP setting from the vector, including the ones the
   vector leaves at Frama-C's default: unsigned checks off unless
   `-warn-unsigned-overflow` / `-warn-unsigned-downcast` appear, pointer-formation
   checks off unless `-warn-invalid-pointer` appears. A setting MCP cannot pin to
   the vector's meaning goes to `unreproduced_options`.

8. **Measured-inert omissions keep evidence (decided).** The alternative made
   every ActoRT run exploratory, because all of them carry options the socket
   cannot apply. The cost is that the claim rests on a measurement the recipe's
   author made, so the result prints it beside the run, and an omission with an
   empty `measured` is refused. A token left unapplied and not listed still
   goes to `unreproduced_options` and removes evidence.

9. **Pilot entry point is `run_wp` only (amended).** The first version of
   this document said `check/run_wp`. `check` is a larger pipeline whose
   payload function is at the length ceiling, and the pilot proofs are
   `run_wp` proofs, so `check` follows once the executor exists. A recipe name
   given to `check` is refused with a message naming `run_wp`.
10. **Inlining is not a legacy profile key.** `inline_calls` enters through the
    internal load request only, so the legacy profile's key set and its
    `deny_unknown_fields` contract do not change. It is emitted for the main
    spawn and cleared when load options are projected onto a printed AST, whose
    inlined function no longer exists.
11. **Profile registry (decided).** Recipe profiles live in a second map beside
    the legacy one, filled by the same parse call under the same lock. One JSON
    object cannot repeat a key, so a name cannot be both; a legacy lookup of a
    recipe name is refused with a targeted message. This leaves every legacy
    reader and test untouched, and no reader can default a recipe name away.
12. **Smoke ignores the property filter, declared (measured).** The probe
    drops every `-wp-prop`, on purpose. Both native smoke vectors carry
    `-wp-prop=-@terminates`; measured, it changes nothing: channel smoke is 20
    of 21 either way, sched-smoke 16 of 22 with the same five failed lines
    either way. A recipe smoke run lists that token as an inert omission with
    this measurement; unlisted, the token is unreproduced.

## 7. Risks and open items (to measure before refinement)

1. Inlining, measured on 33.0 with channel handoff through the MCP server
   (native: 77/77 with `-inline-calls _ac_channel_unbind_message`; 68 goals and
   1 timeout without it). Passing the flag to the spawned Frama-C reproduces
   both numbers exactly (77/77 and 67 valid plus 1 timeout). So `inline_calls`
   is a load-time option of the project, carried like machdep and the cpp
   arguments in the spawn arguments, and the setters
   (`kernel.parameters.setInlineCalls` and the others the 33.0 `-server-doc`
   lists) are not needed and not used. The post-parse effect of a setter stays
   unmeasured on purpose; nothing depends on it. Frama-C 32.1, measured
   natively on channel handoff: 77/77 with the inline option, 67 valid plus 1
   timeout without it, and 20 of 21 smoke tests (29 of 35 without
   `-wp-no-smoke-dead-call`), all identical to 33.0. The MCP route was not run
   on 32.1, because the only 32.1 install here lacks the ast-utils plug-in;
   the options themselves behave the same.
   Consequence for M2: `inline_calls` joins the load identity, so a recipe with
   a different list is a different load (a respawn), never an in-place reload.
2. Smoke, measured on the same run (native: 20 of 21 smoke tests pass, 1
   "Failed smoke-test", with `-wp-no-smoke-dead-call` and prover z3 only). The
   probe differs in three ways that the recipe vector cannot change today:
   - It is a separate Frama-C over the printed AST, which already has the
     inlined body and no longer contains the inlined function. Giving that
     process `-inline-calls` aborts it ("no function ..."), so spawn-time
     options are split in two sets: the session's, and the probe's. The probe
     never receives `-inline-calls`.
   - It runs dead-call smoke goals (no `-wp-no-smoke-dead-call`): 41 goals, 6
     failed, against 21 and 1 natively.
   - It uses the run's provers (alt-ergo,z3), not the smoke vector's z3.
   The one failure native expects, `..._wp_smoke_dead_code_...`, is present in
   the probe (1 of 6); the other 5 are dead-call goals. The probe's `by_kind`
   maps dead-call and dead-code both to `unreachable_code`, so a count by kind
   gives 6, not 1.
   Decided: the probe learns the native option instead of M4 counting by goal
   name, because reproducing the flag is an observation and a name match is an
   equivalence claim. Design: the smoke run settings gain `smoke_dead_call`
   (default true, so every existing check and run_wp keeps its goals); the
   interpreter sets it false from `-wp-no-smoke-dead-call`; the probe appends
   that flag when it is false. The probe's prover list already follows the
   run's, so a smoke run whose vector says `-wp-prover z3` probes with z3. The
   probe still takes no property filter, for the reason in its source comment.
   Expected result on channel handoff: 21 goals, 1 failure, equal to native.
3. Provers: resolved. Several provers run on the socket, and the 87 against 80
   gap was the unsigned default (decision 7), not the provers.
4. Token diff against `make -n`, measured on the 6 runs of sched-pop (pop,
   no-count, smoke, node) and chan-handoff (proof, smoke), with the vector as
   the Makefile expands it. Every token has a counterpart except two options.
   Five runs carry both (COMMON); chan-handoff's smoke run carries only the
   first:
   - `-no-warn-unaligned-pointer`: no setting on the socket route today.
     Measured: sched-pop is 80/80 natively with and without it.
   - `-wp-warn-key pedantic-assigns=inactive`: no setting either. Measured on
     sched-pop: 80/80 either way, and the only difference is 7 pedantic-assigns
     warnings (16 warnings against 9).
   Two further facts for M2: sched-smoke repeats `-wp-prover` (COMMON's
   `alt-ergo,z3`, then `z3`), which Frama-C accumulates as a list, and
   `-inline-calls` needs the new load option (item 1). The threshold set here (about one
   unreproducible token per run) is exceeded literally: two options in the
   COMMON runs. Both are measured inert for the goal set, so the question is
   policy, not feasibility: does a measured-inert omission keep a run's
   result as evidence? Resolved by decision 8: a recipe may list
   `inert_omissions`, each with its tokens and the measurement that justifies
   it; the result shows them, and evidence stays true only while they are
   listed and the measurement is named. Unlisted unreproduced options still
   make the run exploratory.

## 8. Concurrency

Not applicable beyond what exists: a run holds the main WP lock for the
duration, as `run_wp` does.

## 9. Pilot

sched-pop (4 runs) and chan-handoff (2 runs), as hand-written test data. The
pilot's questions: does a filtered run keep its scope from the first call
(the step 1 regression, now driven from a recipe), and can MCP reproduce
chan-handoff's inlining, memory model and smoke settings. Channel handoff
starts only after step 1 is merged.
