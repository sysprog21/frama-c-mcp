---
name: frama-c-proofreader
description: Verify and proofread C code with ACSL using this repository's Frama-C MCP workflow, Frama-C WP static proof, EVA alarms, and optional E-ACSL runtime checks. Use when asked to run Frama-C, check ACSL contracts, explain WP goals, inspect EVA alarms, validate C annotations, or state what a C proof does and does not establish.
---

# Frama-C Proofreader

## Workflow

Prefer the MCP server when it is available. Start with the install check and the shortest useful call:

```text
self_check {}
reload_project {files, rte: true}
check {function?, timeout?}
```

If `check` reports alarms or non-valid goals, inspect the concrete payload before changing code:

```text
get_wp_goals {want: ["alarms"], function?, status?}
get_wp_goals {want: ["investigation"], marker, depth}
get_wp_goals {function, status?}
context {function, want: ["current_annotations", "function_ast"]}
```

`investigation` takes the property marker off an alarm or goal row. A `check`
payload is not proved while `incomplete[]` has any entry; read each entry's
guidance before treating a valid goal as evidence.

Validate candidate ACSL with dry-run injection first:

```text
inject_all_annotations {function, dry_run: true, annotations: [{kind, acsl, ...}]}
inject_all_annotations {function, annotations: [{kind, acsl, ...}]}
run_wp {functions: [function]}
```

Use `run_e_acsl` only as runtime evidence for concrete executions. If it is unavailable or fails to compile instrumentation, report that runtime checking was unavailable.

Read the [MCP workflow](references/mcp-workflow.md) for the full call order,
[WP output](references/wp-output.md) when interpreting goals, and
[E-ACSL output](references/e-acsl-output.md) before making runtime-check
claims. Run the [example verifier](scripts/verify.sh) to check the bundled
abs-int examples with the installed toolchain; the parser example is checked
by its own README commands. It fails when it verified nothing, so run it with
VERIFY_ALLOW_SKIP=1 only where the toolchain is deliberately absent.

## Reporting

Always separate these outcomes:

- Environment failure: tool missing, prover not configured, instrumentation failed.
- Static proof gap: WP did not prove a goal; this is not automatically a bug.
- Runtime violation: E-ACSL found a violation on an executed path.
- Proven under assumptions: WP proved the generated goals for the ACSL and RTE configuration that actually ran.

Do not claim proof without tool output. Report exact goal names, proof counts, and whether `rte: true` or `-wp-rte` was used.

Before calling a function verified, run `check {files, smoke: true}` and confirm there is no `SMOKE_TEST_FAILED`: a contradictory `requires` or dead code makes every goal in scope provable, and only smoke tests notice.

## Parsers and other untrusted-input code

A parser that proves free of runtime errors can still parse wrongly. Before calling one verified, check that its contract forces success on valid input (not only `-1` on bad input), ties each output to the input, and gives empty, NULL, zero-length and truncated input their own clauses. `docs/writing-acsl.md` in the frama-c-mcp repository (`Parsers over untrusted input`, not bundled with this skill) has the shapes; `examples/parser/README.md` has measured counts and what is only exercised by its harness.

- Mutate the body by one line (wrong increment, off-by-one guard) and rerun: a spec that still proves the mutant is RTE-only.
- A harness `main` without an `ensures` proves nothing about itself: say so, and report what running it shows instead. Keep its checks branch-free, since `if (wrong) fail = 1;` is dead code in a correct parser and `check {smoke: true}` reports `SMOKE_TEST_FAILED`.
- Do not add `loop unroll` to quiet an Eva alarm without testing `check` afterwards (see the example's README for why on Frama-C 33.0).

## Boundaries

WP proves obligations generated from the C program and ACSL. It does not prove requirements that were omitted from the specification.

EVA alarms and WP goals are complementary. A clean WP result does not replace checking missing frame conditions or assumed callee contracts.

E-ACSL checks only executed paths and inputs. Passing one run is evidence, not exhaustive proof.
