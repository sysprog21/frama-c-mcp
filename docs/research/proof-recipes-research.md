# Proof recipes: research report

Stage: research (docs/workflow.md section 2.1), revised after review by Codex
and a Claude subagent. Nothing here is implemented.
Scope: step 2 of the ActoRT follow-up, "give each proof track one
machine-readable recipe", piloted on scheduler-pop and channel handoff.

## 1. What exists

### In this repository

`reload_project {verify_profiles}` already registers what a build system proves
each target under, and `run_wp` / `check` accept `verify_profile` to prove under
it. README "Proving what the build system proves" and the doc comments on
`ReloadProjectParams` in `src/mcp/types.rs` describe it. A profile can carry:

- to load: `sources`, `machdep`, `include_paths`, `isystem_paths`, `nostdinc`,
  `defines`, `force_includes`, `reproduce`
- to prove: `functions`, `model`, `provers`, `timeout_seconds`, `rte`,
  `nostdinc`, optionally `rte_unsigned`, `rte_pointer`
- to bound the claim: `min_goals`, `build_gates` (echoed back as
  `declared_build_gates_not_run_here`)

Its stated source of truth is the build system, emitted by
`make print-verify-profiles`, so it cannot drift from the command that decides.
A load that deviates from the profile is refused as that target's evidence. A
profiled `run_wp` also refuses `prop` today (`analysis.rs`, the profile
override check), so a track whose recipe filters properties cannot be run under
its profile until that is changed.

One profile is one set of settings. A profile has no notion of several runs.

### In ActoRT (`tools/frama-c`)

The native gate is a Makefile plus `check-gate.py` (mutation tests that prove
the gate rejects broken trees; it does not run the gate),
`check-ledger-floors.py` and `check-acsl-coverage.py`. The verdict is two awk
filters (`wp_gate`, `smoke_gate`) that read numeric expectations from Make
variables (`*_GOALS` floors, `*_DEAD` exact counts). There is no
`print-verify-profiles` target, so nothing feeds the registry today.

**A track is several runs, not one.** This is the main structural fact.

| Track | Runs | What differs between them |
|---|---|---|
| sched-pop (`check-sched`, Makefile 267-290) | 4 | Typed+cast pop (80 goals); the same with `-DAC_TM_NO_READY_COUNT=1` (72); a z3 smoke run, `-wp-smoke-tests`, `-wp-prop=-@terminates` (5 unreachable); a Bytes run over `_ac_runq_node_actor` (4) |
| chan-handoff (`check-chan-handoff`, Makefile 343-351) | 2 | the proof run, with `COMMON` (77 goals); the smoke run, which omits `COMMON` (no `-wp-rte`), uses z3, `-wp-smoke-tests -wp-no-smoke-dead-call`, and `-no-warn-unaligned-pointer` (1 unreachable) |

Each run has its own flags, its own `-wp-fct` list, its own goal floor or
unreachable count. A per-track recipe with one argument vector and one
`min_goals` cannot say this.

Flag use in `tools/frama-c/Makefile`, counted as occurrences of the literal
token outside comments, before Make expansion: `-I` 40, `-wp-fct` 24,
`-cpp-extra-args` 22, `-inline-calls` 6, `-wp-prop` 5, `-wp-model` 5,
`-no-warn-unaligned-pointer` 2, `-wp-smoke-tests` 2, `-std` 2,
`-wp-warn-key` 1, `-wp-no-smoke-dead-call` 1. `COMMON` (Makefile 47-51)
supplies `-machdep gcc_x86_32`, `-wp -wp-rte`, `-wp-prover alt-ergo,z3`,
`-wp-timeout 5`, and the pedantic-assigns warn key to every run that uses it.
Counts by line rather than token differ (for example `-I` is on 19 lines).

## 2. The gap

Grepping `src/` finds no occurrence of `-inline-calls`, `inline_calls`, or the
unaligned-pointer policy. `-std` appears only in a comment about compilation
database flags (`project.rs`, and it records no measured effect). `-wp-warn-key`
appears only as text the classifier reads. There is no profile field for an
expected unreachable count; a `smoke` switch exists, but it asks for the probe
and takes no expectation.

Which of these the pilot tracks need, from the table above:

- `-inline-calls`: chan-handoff only (`_ac_channel_unbind_message`).
- unaligned-pointer policy: the chan-handoff smoke run only.
- expected unreachable count: both tracks (5 and 1).
- `-std`: neither pilot.

So the pilots need three settings MCP cannot state, not four.

A profile that omits them loads and proves without complaint. That is what
happened in the replay done for step 1, and it is this author's measurement,
not an ActoRT result: the sched-pop pop run through the socket with
`-@terminates` gave 87 goals with three alt-ergo timeouts, against the ledger's
native 80 of 80 (`proof-ledger.md`, sched-pop row). Nothing in the MCP result
said why the two differ. The cause was then measured (Frama-C 33.0, cache off, scheduler-pop pop run,
`-@terminates`): the same socket run with `rte_unsigned: false` gave 80 goals,
80 valid, matching the native gate. The socket run gave 87 because this server
turns on unsigned-wraparound checks whenever RTE is on, and ActoRT's `COMMON`
leaves them at Frama-C's default of off. Provers were not the cause (alt-ergo
and `alt-ergo,z3` both gave 87, 84 valid, 3 timeouts), and neither was
`-no-warn-unaligned-pointer` (the native run gives 80 of 80 with and without
it). So a native argument vector says nothing about unsigned checks, and the
interpreter must treat the absence of `-warn-unsigned-overflow` as a setting.

Whether the live socket can set each missing option is unmeasured. The kernel
server exposes parameter setters; which of the options has one on Frama-C 32.1
and 33.0 is a refinement-stage measurement from `-server-doc`.

Several provers are available on the socket: the singular `prover` argument
takes a comma-separated list and the server toggles each prover
(`apply_prover_selection`). Only the plural `provers` list takes the isolated
route. An earlier draft of this report and of the architecture said the socket
supports one prover; that was wrong.

The isolated CLI route builds its arguments from supported fields and runs one
command per prover (`wpcli.rs`). It has no arbitrary-argument input, and its
smoke probe deliberately omits `-wp-prop`. Honouring a native flag there needs
new work; it is not a free fallback.

## 3. Options

**A. Extend `verify_profiles`** with the missing structured fields and a list of
runs. For: reuses the registry, the refusal-on-deviation rule and the receipt
identity. Against: every field is an MCP source change, and a flag nobody
thought to add is invisible.

**B. Derive profiles from the Makefile** (`make -n`). For: no second
declaration. Against: parsing shell and Make output is fragile, and the verdict
stays in awk.

**C. A standalone recipe file** read by both. For: the one declaration the
request describes. Against: the native gate must be changed to read it, and a
second registry format sits beside `verify_profiles`.

**D. A, with each run's argument vector as the only description of the run.**
The recipe is the `verify_profiles` JSON, extended with a list of runs. Each run
is its exact Frama-C argument vector plus its expectations (goal floor,
unreachable count). MCP derives every setting from the vector and reports each
argument it cannot reproduce under `unreproduced_options`, in the result and in
the receipt; a run with a non-empty list is not offered as evidence for the
track. There are no independently authored structured fields beside the vector.

The earlier draft of D kept a vector next to structured fields. Both reviewers
named that as its biggest risk: the two can disagree when one is edited, and
MCP would then report a run as reproduced that ran something else. Making the
vector the sole source removes the disagreement. The cost is that MCP needs a
flag parser and a table of the flags it understands, which is the part that
will lag the Makefile; the `unreproduced_options` list is what keeps that lag
visible instead of silent.

## 4. Recommendation

D, with the vector as the only source. It is the only option where an option MCP
does not know about shows up as a named difference, and it extends an existing,
tested mechanism.

## 5. Decisions taken (after review)

1. **ActoRT is not edited by this pilot.** The recipes for the two pilot tracks
   are written as data in this repository. The native half (a
   `print-verify-profiles` target or a runner that builds each command from the
   recipe) is a proposed patch, delivered as a separate diff, and is applied to
   `../actort` only if the user says so. Without it "one declaration for both"
   is not achieved, and the report must say so.
2. **A flag MCP cannot set on the socket makes the track not reproducible.**
   The isolated route may be used as a labelled investigation run, never as
   evidence, and only after it gains an argument input.
3. **The recipe carries the expected goal floor and the exact unreachable count
   per run**, so the coverage report (step 3) reads expected and observed from
   one place.

## 6. Cheapest check before building

For the three pilot runs (sched-pop proof, sched-pop smoke, chan-handoff
smoke), hand-write the recipe, build the command line from it, and diff it as a
token multiset against `make -n`. No Frama-C is needed. If more than about one
flag per run is left over, the recipe is not carrying the run and D reduces to
C. Then replay both commands with the cache disabled in a scratch directory and
compare goal ids, verdicts and unreachable diagnostics; the ledger baseline for
chan-handoff is 77 goals proved and one unreachable statement.

## 7. Existing formats elsewhere

Added after the implementation, from pages read on 2026-12-14. It compares
the recipe with how other tools describe a re-runnable verification run; it is
a survey of documentation, not a measurement of those tools.

- Frama-C: a run is its argv. "-compilation-db" (a JSON file or a directory
  holding compile_commands.json) acts as "-cpp-extra-args-per-file"; when both
  name flags for a file, the per-file option wins and the database flags are
  ignored, and the manual specifies no diagnostic. "-save" and "-load" keep a binary session of
  parameters and results, and a changed parameter discards the dependent
  results. The suite's test_config files (read from the Frama-C-snapshot
  repository, version 20.0) set defaults for a test directory, and a test's own
  overrides sit in run.config comments inside its source.
- SPARK and GNATprove: the Proof_Switches attribute of a project file, with
  precedence command line, then file, then project, and a whitelist for
  file-specific switches; per-unit TOML manifests carry provers, timeout and
  level.
- Why3: a session file records earlier attempts, and "why3 replay" reports the
  differences per goal and exits 1 on any, which is the closest existing
  per-item reproduction report.
- Dafny: dfyconfig.toml with an options table named like the command line, a
  base chain for inheritance, and command-line precedence. An option a command
  cannot use is ignored, and an option no command knows draws a warning.
- Clang JSON compilation database: the exact argument vector per source file,
  no expectations, no link information, and no stated rule for an entry a
  consumer cannot honor.
- CBMC: a regression record names the options and the output patterns that must
  and must not match; an unmatched pattern fails the test.

Against the recipe: the same ideas are an exact argv per run (the compilation
database), expectations beside the command (CBMC, Frama-C tests), and two
consumers with a precedence rule. Nothing surveyed has the two features the
recipe adds: a declared deviation or measured-inert omission with an
author-written reason, and a per-token report of what a consumer applied, could
not apply or excused. The existing formats do better in four places: Frama-C
and Why3 track staleness of recorded results, GNATprove layers scope with
explicit precedence, the compilation database is consumed by many tools, and
Dafny avoids repeating options through inheritance. The recipe has no scope
layering, and using an argument array for the vector, as the compilation
database does, matches convention.

## 8. Not covered

Not verified in the survey: the Frama-C 33.0 test configuration format (only
the version 20.0 snapshot was read), GNATprove's behavior for a forbidden
switch in a project file, how Why3 combines an extra configuration with the main
one, ESBMC, and how CBMC treats an unsupported option. The comparison with the
literature on proof reproducibility is not done. The Frama-C setter
availability is unmeasured. Step 3 (the shared coverage report) is not designed
here.
