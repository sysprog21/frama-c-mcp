# Proof recipes: test report

Covers the implementation of docs/design/proof-recipes (steps 0 to 5). Measured
on Frama-C 33.0, Alt-Ergo 2.6.3 and Z3 4.8.12, against ActoRT's own Makefile
vectors, expanded with make -n.

Scope of the measurements: the replay below ran before recipe proofs moved to
WP's own batch selection (the execStartRecipeProofs request). That change
alters what a vector means where it is silent: the prover, timeout and cache
come from WP rather than from values this server sets, `-wp-prover` lists
accumulate and honor removals instead of the last one winning, and a smoke
run with no timeout uses WP's. The goal counts and verdicts in the table were
not re-measured against it. The automated tests in section 5 and the stdio
suite cover the new behavior; the replay itself still needs a rerun.

## 1. Replay through the server

Each run registered as a recipe, then `run_wp {verify_profile, run}`. Every run
loads in a fresh Frama-C process. The recipes list the two options this server
cannot apply (`-no-warn-unaligned-pointer`, `-wp-warn-key
pedantic-assigns=inactive`) as inert omissions with their measurements, and the
smoke runs also list `-wp-prop`.

| Run | Native gate | Through the server | Reproduced | Gate | Evidence |
|---|---|---|---|---|---|
| sched-pop, pop | 80 of 80, floor 80 | 80 of 80 | yes | held | yes |
| sched-pop, ready_count compiled out | 78 of 78, floor 72 | 78 of 78 | yes | held | yes |
| sched-pop, smoke | 5 "Failed smoke-test" lines | 6 failed goals (16 of 22) | yes | failed: `RECIPE_UNREACHABLE_MISMATCH` | no |
| channel handoff, proof (inlines `_ac_channel_unbind_message`) | 77 of 77, floor 77 | 77 of 77 | yes | held | yes |
| channel handoff, smoke (`-wp-no-smoke-dead-call`) | 1 failure | 1 failure (20 of 21) | yes | held | yes |

The design's sixth replay, the scope check on sched-pop, was not run; see
section 4.

## 2. The sched-smoke difference

The gate counts "Failed smoke-test" warning lines. WP prints one per source
position, so two failed goals at one position give one line.

- Native: 96 of 102 goals proved, so 6 failed goals, and 5 warning lines.
- Through the probe: 22 smoke goals, 16 passed, 6 failed, and the same six names.
- By hand on a printed AST: 6 warning lines, because printing drops the columns
  WP merges positions by. In the probe's captured text: 0 lines. So the warning
  count cannot be recovered from the printed AST, and a field reading it was
  built and reverted.
- Channel handoff agrees: 1 failed goal, 1 line.

Consequence: a recipe expecting the gate's 5 reports a mismatch against the
probe's 6. This is reported, not hidden. Resolving it needs a decision (an
MCP-only field, or a different expectation); none was taken.

## 3. Other measurements

- WP's default timeout is 2 seconds (`frama-c -wp-help`, 33.0); the smoke
  probe's own default is 10. The result prints which default applied.
- With RTE on, this server turns unsigned-wraparound checks on by default. Native
  turns them on only with `-warn-unsigned-*`. The executor sets them from the
  vector, which is what makes sched-pop 80 rather than 87.
- `-inline-calls _ac_channel_unbind_message` is needed for channel handoff:
  77 of 77 with it, 67 valid and 1 timeout of 68 without it (native and through
  the server). The smoke probe must not receive it: it reads the printed AST,
  where the function is already gone, and aborts.
- Without `-wp-no-smoke-dead-call` the probe gives 41 goals with 6 failures on
  channel handoff; with it, 21 and 1, matching native.
- `-no-warn-unaligned-pointer` and `-wp-warn-key pedantic-assigns=inactive` leave
  sched-pop at 80 of 80; the second only removes 7 warnings.
- `-wp-prop=-@terminates` does not change smoke results (sched-smoke 16 of 22 and
  channel 20 of 21, either way).
- Cost: the four replays after the first took 2m15s together, each including a
  fresh Frama-C process and its proof. The respawn alone was not timed separately.

## 4. Not measured

- The "sched-pop 80 of 80 fresh, and again after an unfiltered run" scope
  regression, driven from a recipe. Each recipe run respawns, so the case it
  guarded cannot arise there, but it was not replayed.
- Frama-C 32.1 through the server. The 32.1 switch has no ast-utils plug-in;
  natively it matches 33.0 on channel handoff.
- Recipes emitted by ActoRT's own build. They were written by hand from the
  Makefile output; ActoRT has no target that prints them.
- `build_gates` are carried and not run.

## 5. Automated tests added

- Unit: parser and refusals, deviations, omissions, registry, recipe-name refusal
  (state); interpreter, conservation, defaults, errors, expectation check and
  result (recipe); `inline_calls` argv, identity and validation (wp-classify);
  recipe receipt refused as a conclusion (state).
- Stdio: `a_recipe_run_is_evidence_only_when_its_vector_was_applied_and_its_gate_held`
  covers faithful, unfaithful, excused, below-floor and smoke runs, the identity
  inside the receipt, the model reaching WP, and the refusals.
- Mutation check on the interpreter: disabling the unsigned-pair and
  prover-supersession rules fails two tests each time. The supersession rule
  was later replaced by accumulation, and the empty-entry and quoted-operand
  rules were checked the same way.
- Full gates at the last full run: 18 of 18, 782 unit and 202 stdio tests; 783
  unit tests after the review fixes.
